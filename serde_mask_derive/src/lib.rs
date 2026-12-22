//! Derive macro for [`serde_mask`](https://docs.rs/serde_mask). Use it through that crate.

use proc_macro2::{Group, TokenStream, TokenTree};
use quote::{ToTokens, format_ident, quote};
use syn::{
    Attribute, Data, DeriveInput, Error, Expr, Field, Fields, GenericParam, Generics, Ident, Lit,
    LitStr, Meta, Path, Result, Token, Type, TypePath, Visibility, WherePredicate,
    ext::IdentExt,
    parse::ParseStream,
    parse_quote, parse_quote_spanned,
    punctuated::Punctuated,
    spanned::Spanned,
    visit::{self, Visit},
};

/// Implements `Mask`. The documentation of the trait describes the attributes.
#[proc_macro_derive(Mask, attributes(mask, serde))]
pub fn derive_mask(input: proc_macro::TokenStream) -> proc_macro::TokenStream {
    let input = syn::parse_macro_input!(input as DeriveInput);

    expand(input)
        .unwrap_or_else(Error::into_compile_error)
        .into()
}

/// Generates a private copy of the type that derives serde's `Serialize` on behalf of the
/// original, through `#[serde(remote)]`. In the copy, one of our functions serializes each field.
///
/// Serde therefore handles its own attributes, and they need no support here.
fn expand(mut item: DeriveInput) -> Result<TokenStream> {
    let name = item.ident.clone();
    let copy = format_ident!("__Masked{}", name.unraw());
    item.ident = copy.clone();

    let attributes = take_container_attributes(&mut item.attrs, &name)?;

    let this = {
        let (_, generics, _) = item.generics.split_for_impl();
        quote!(#name #generics)
    };
    let mut fields = FieldRewriter {
        this,
        generics: item.generics.clone(),
        functions: Vec::new(),
        bounds: Vec::new(),
    };

    match &mut item.data {
        Data::Struct(data) => {
            reject_skipped_newtype(&data.fields)?;
            fields.rewrite_all(&mut data.fields)?;
        }

        Data::Enum(data) => {
            for variant in &mut data.variants {
                take_variant_attributes(&mut variant.attrs)?;
                fields.rewrite_all(&mut variant.fields)?;
            }
        }

        Data::Union(_) => return Err(Error::new(name.span(), "a union cannot be serialized")),
    }

    let FieldRewriter {
        functions, bounds, ..
    } = fields;

    item.vis = Visibility::Inherited;
    item.generics.make_where_clause().predicates.extend(bounds);
    let (impl_generics, type_generics, where_clause) = item.generics.split_for_impl();

    Ok(quote! {
        #[automatically_derived]
        #[allow(deprecated, clippy::all, clippy::pedantic)]
        impl #impl_generics ::serde_mask::Mask for #name #type_generics #where_clause {
            fn mask<__S: ::serde_mask::__private::serde::Serializer>(
                &self,
                session: &::serde_mask::Session,
                serializer: __S,
            ) -> ::core::result::Result<__S::Ok, __S::Error> {
                #(#functions)*

                #[allow(dead_code)]
                #[derive(::serde_mask::__private::serde::Serialize)]
                #(#attributes)*
                #item

                ::serde_mask::__private::enter(session, || #copy::serialize(self, serializer))
            }
        }
    })
}

/// How a field is masked, from its `#[mask(...)]` attribute.
enum Rule {
    /// No attribute: by the type's own `Mask` implementation.
    Own,
    Plain,
    Class(String),
    With(Path),
}

struct FieldRewriter {
    /// The original type, which replaces `Self` in the types of the fields.
    this: TokenStream,
    generics: Generics,

    /// Collected while rewriting.
    functions: Vec<TokenStream>,
    bounds: Vec<WherePredicate>,
}

impl FieldRewriter {
    fn rewrite_all(&mut self, fields: &mut Fields) -> Result<()> {
        fields.iter_mut().try_for_each(|field| self.rewrite(field))
    }

    /// Replaces the field's attributes, so that serde serializes it through our function.
    fn rewrite(&mut self, field: &mut Field) -> Result<()> {
        let rule = parse_rule(&field.attrs)?;
        let mut serde = parse_serde(&field.attrs)?;

        field.vis = Visibility::Inherited;
        field.attrs.clear();

        let ty = replace_self(field.ty.to_token_stream(), &self.this);
        field.ty = syn::parse2(ty)?;

        // Serde does not touch the field, so its type does not have to be maskable. The exception
        // is a newtype struct, see `reject_skipped_newtype`.
        if !is_skipped(&serde) {
            let custom = take_custom_serializer(&mut serde)?;
            let function = self.function_for(&rule, custom, &field.ty)?;

            // An error about the field's type is reported at the location of this string.
            let function = LitStr::new(&function, field.ty.span());
            serde.push(parse_quote!(serialize_with = #function));
        }

        // Bounds that serde would need are irrelevant, because no field uses `Serialize` directly.
        serde.retain(|meta| !meta.path().is_ident("bound"));

        field.attrs.push(parse_quote!(#[serde(#(#serde),*)]));
        Ok(())
    }

    /// Returns the path of the function that serializes the field, generating it if needed.
    fn function_for(&mut self, rule: &Rule, custom: Option<Path>, ty: &Type) -> Result<String> {
        let private = quote!(::serde_mask::__private);
        let body = match (rule, custom) {
            (Rule::Own, None) => {
                self.require(ty, &parse_quote!(::serde_mask::Mask));
                return Ok("::serde_mask::__private::field".to_owned());
            }

            (Rule::Plain, None) => {
                self.require(ty, &parse_quote!(#private::serde::Serialize));
                return Ok("::serde_mask::__private::plain".to_owned());
            }

            // Generic, because the type of a field such as `T::Item` is enough to call a
            // function but not enough to infer what `T` is.
            (Rule::Class(class), None) => {
                self.require(ty, &parse_quote!(#private::serde::Serialize));
                return Ok(self.add_function(
                    &quote!(__T: #private::serde::Serialize + ?Sized,),
                    &quote!(__T),
                    &quote!(),
                    &quote! {
                        #private::class(#class, serializer, |s| {
                            #private::serde::Serialize::serialize(value, s)
                        })
                    },
                ));
            }

            // Serde would call the custom function instead of the type's `Mask`, so whatever
            // is sensitive in the type would be sent as it is.
            (Rule::Own, Some(custom)) => {
                return Err(Error::new_spanned(
                    custom,
                    "a field with its own serializer needs `#[mask(plain)]` or `#[mask(some_class)]`",
                ));
            }

            (Rule::With(_), Some(custom)) => {
                return Err(Error::new_spanned(
                    custom,
                    "`#[mask(with = ...)]` replaces the field's own serializer, use only one",
                ));
            }

            (Rule::Plain, Some(custom)) => quote! {
                #private::plain_with(serializer, |s| #custom(value, s))
            },
            (Rule::Class(class), Some(custom)) => quote! {
                #private::class(#class, serializer, |s| #custom(value, s))
            },
            (Rule::With(path), None) => quote! {
                #private::with(serializer, |session| #path(value, session))
            },
        };

        // These call a function of the user. The exact type is needed to turn a `&String` into
        // the `&str` that it may take.
        let (generics, predicates) = self.used_generics(ty);

        Ok(self.add_function(
            &quote!(#(#generics,)*),
            &ty.to_token_stream(),
            &quote!(#(#predicates,)*),
            &body,
        ))
    }

    fn add_function(
        &mut self,
        generics: &TokenStream,
        value: &TokenStream,
        predicates: &TokenStream,
        body: &TokenStream,
    ) -> String {
        let name = format_ident!("__serialize_field_{}", self.functions.len());

        self.functions.push(quote! {
            fn #name<#generics __S>(
                value: &#value,
                serializer: __S,
            ) -> ::core::result::Result<__S::Ok, __S::Error>
            where
                __S: ::serde_mask::__private::serde::Serializer,
                #predicates
            {
                #body
            }
        });

        name.to_string()
    }

    /// Adds a bound for each type parameter that occurs in the field.
    ///
    /// The rules are those of serde: `T::Item` needs the bound instead of `T`, and
    /// `PhantomData<T>` needs none.
    fn require(&mut self, ty: &Type, bound: &Path) {
        let mut search = ParamSearch {
            params: self.generics.type_params().map(|p| &p.ident).collect(),
            found: Vec::new(),
        };
        search.visit_type(ty);

        let found = search.found;
        self.bounds.extend(
            found
                .iter()
                .map(|ty| -> WherePredicate { parse_quote!(#ty: #bound) }),
        );
    }

    /// The part of the type's generics that a function needs to name the type of a field.
    fn used_generics(&self, ty: &Type) -> (Vec<GenericParam>, Vec<WherePredicate>) {
        let name = |param: &GenericParam| match param {
            GenericParam::Lifetime(param) => param.lifetime.ident.clone(),
            GenericParam::Type(param) => param.ident.clone(),
            GenericParam::Const(param) => param.ident.clone(),
        };

        let (mut used, unused): (Vec<_>, Vec<_>) = self
            .generics
            .params
            .iter()
            .cloned()
            .partition(|param| mentions(ty.to_token_stream(), &name(param)));

        for param in &mut used {
            match param {
                GenericParam::Type(param) => param.default = None,
                GenericParam::Const(param) => param.default = None,
                GenericParam::Lifetime(_) => {}
            }
        }

        let predicates = self
            .generics
            .where_clause
            .iter()
            .flat_map(|clause| &clause.predicates)
            .filter(|predicate| {
                !unused
                    .iter()
                    .any(|param| mentions(predicate.to_token_stream(), &name(param)))
            })
            .cloned()
            .collect();

        (used, predicates)
    }
}

/// Finds the types in a field that need a bound: `T`, `T::Item` and `<T as Trait>::Item`.
struct ParamSearch<'a> {
    params: Vec<&'a Ident>,
    found: Vec<TypePath>,
}

impl<'ast> Visit<'ast> for ParamSearch<'_> {
    fn visit_type_path(&mut self, ty: &'ast TypePath) {
        let is_param = match &ty.qself {
            Some(qself) => self
                .params
                .iter()
                .any(|param| mentions(qself.ty.to_token_stream(), param)),
            None => ty
                .path
                .segments
                .first()
                .is_some_and(|first| self.params.contains(&&first.ident)),
        };

        if is_param {
            self.found.push(ty.clone());
            return;
        }

        let last = ty.path.segments.last();
        if last.is_some_and(|last| last.ident != "PhantomData") {
            visit::visit_type_path(self, ty);
        }
    }
}

fn parse_rule(attributes: &[Attribute]) -> Result<Rule> {
    let mut rule = Rule::Own;

    for attribute in attributes.iter().filter(|a| a.path().is_ident("mask")) {
        if !matches!(rule, Rule::Own) {
            return Err(Error::new_spanned(
                attribute,
                "a field takes one `#[mask(...)]`",
            ));
        }

        let Meta::List(list) = &attribute.meta else {
            return Err(Error::new_spanned(
                attribute,
                "name what the value is, for example `#[mask(user)]`",
            ));
        };

        rule = list.parse_args_with(|input: ParseStream| {
            // Any word is a valid class, including keywords such as `type`.
            let word = input.call(Ident::parse_any)?;

            if word == "with" && input.peek(Token![=]) {
                input.parse::<Token![=]>()?;
                return input.parse().map(Rule::With);
            }

            Ok(match word.unraw().to_string() {
                word if word == "plain" => Rule::Plain,
                word => Rule::Class(word),
            })
        })?;
    }

    Ok(rule)
}

fn parse_serde(attributes: &[Attribute]) -> Result<Vec<Meta>> {
    let mut metas = Vec::new();

    for attribute in attributes.iter().filter(|a| a.path().is_ident("serde")) {
        let list = attribute.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)?;
        metas.extend(list);
    }

    Ok(metas)
}

fn is_skipped(serde: &[Meta]) -> bool {
    serde
        .iter()
        .any(|meta| meta.path().is_ident("skip") || meta.path().is_ident("skip_serializing"))
}

/// Serde ignores `skip` on the only field of a tuple struct and writes the value.
fn reject_skipped_newtype(fields: &Fields) -> Result<()> {
    let Fields::Unnamed(fields) = fields else {
        return Ok(());
    };

    match fields.unnamed.first() {
        Some(field) if fields.unnamed.len() == 1 && is_skipped(&parse_serde(&field.attrs)?) => {
            Err(Error::new_spanned(
                field,
                "serde ignores `skip` on the only field of a tuple struct and would write the value, use a named field",
            ))
        }
        _ => Ok(()),
    }
}

/// Removes `serialize_with` or `with` and returns the function it stands for.
fn take_custom_serializer(serde: &mut Vec<Meta>) -> Result<Option<Path>> {
    let mut function = None;

    for meta in serde.iter() {
        let is_module = meta.path().is_ident("with");
        if !is_module && !meta.path().is_ident("serialize_with") {
            continue;
        }

        let Meta::NameValue(pair) = meta else {
            return Err(Error::new_spanned(meta, "expected a path in a string"));
        };
        let Expr::Lit(syn::ExprLit {
            lit: Lit::Str(path),
            ..
        }) = &pair.value
        else {
            return Err(Error::new_spanned(
                &pair.value,
                "expected a path in a string",
            ));
        };

        let path: Path = path.parse()?;
        function = Some(if is_module {
            parse_quote_spanned!(pair.value.span()=> #path::serialize)
        } else {
            path
        });
    }

    serde.retain(|meta| !meta.path().is_ident("with") && !meta.path().is_ident("serialize_with"));
    Ok(function)
}

/// Replaces the attributes of the type and returns the `#[serde]` attributes for the copy.
fn take_container_attributes(
    attributes: &mut Vec<Attribute>,
    name: &Ident,
) -> Result<Vec<Attribute>> {
    reject_mask(attributes, "`#[mask]` belongs on a field, not on the type")?;
    let mut serde = parse_serde(attributes)?;
    attributes.clear();

    for meta in &serde {
        if meta.path().is_ident("into") || meta.path().is_ident("remote") {
            return Err(Error::new_spanned(
                meta,
                "with this attribute serde does not serialize the fields of this type, implement `Mask` by hand",
            ));
        }
    }

    // Some formats write the name of a struct, and it must not be the name of the copy.
    let is_renamed = serde.iter().any(|meta| match meta {
        Meta::NameValue(pair) => pair.path.is_ident("rename"),
        Meta::List(list) => {
            list.path.is_ident("rename") && mentions(list.tokens.clone(), &parse_quote!(serialize))
        }
        Meta::Path(_) => false,
    });
    if !is_renamed {
        let name = name.unraw().to_string();
        serde.retain(|meta| !meta.path().is_ident("rename"));
        serde.push(parse_quote!(rename = #name));
    }

    serde.retain(|meta| !meta.path().is_ident("crate") && !meta.path().is_ident("bound"));

    let remote = name.to_string();
    Ok(vec![
        parse_quote!(#[serde(crate = "::serde_mask::__private::serde", remote = #remote)]),
        parse_quote!(#[serde(#(#serde),*)]),
    ])
}

/// Keeps only the `#[serde]` attributes of an enum variant.
fn take_variant_attributes(attributes: &mut Vec<Attribute>) -> Result<()> {
    reject_mask(
        attributes,
        "`#[mask]` belongs on a field of the variant, not on the variant",
    )?;

    if let Some(custom) = take_custom_serializer(&mut parse_serde(attributes)?)? {
        return Err(Error::new_spanned(
            custom,
            "a variant with its own serializer cannot be masked, implement `Mask` by hand",
        ));
    }

    attributes.retain(|attribute| attribute.path().is_ident("serde"));
    Ok(())
}

/// An attribute in the wrong place would otherwise be ignored, and the value sent as it is.
fn reject_mask(attributes: &[Attribute], message: &str) -> Result<()> {
    match attributes.iter().find(|a| a.path().is_ident("mask")) {
        Some(attribute) => Err(Error::new_spanned(attribute, message)),
        None => Ok(()),
    }
}

/// Inside the copy, `Self` would be the copy.
fn replace_self(tokens: TokenStream, this: &TokenStream) -> TokenStream {
    tokens
        .into_iter()
        .flat_map(|token| match token {
            TokenTree::Ident(ident) if ident == "Self" => this.clone(),
            TokenTree::Group(group) => {
                let stream = replace_self(group.stream(), this);
                TokenTree::Group(Group::new(group.delimiter(), stream)).into()
            }
            token => token.into(),
        })
        .collect()
}

fn mentions(tokens: TokenStream, name: &Ident) -> bool {
    tokens.into_iter().any(|token| match token {
        TokenTree::Ident(ident) => ident == *name,
        TokenTree::Group(group) => mentions(group.stream(), name),
        _ => false,
    })
}
