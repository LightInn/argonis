---
"argonis": patch
---

**Failles :** Debian et Ubuntu : la version comparée aux avis est celle du paquet source, comme le font OSV et le suivi de sécurité de Debian (issue 38). Les bibliothèques de samba 4.22.11 (`tevent 2:0.16.2+samba4.22.11…`, `tdb`, `talloc`, `ldb`) ne sortent plus vulnérables à SambaCry ni à Zerologon ; dans l'autre sens, `login` et `bsdutils` (util-linux) ou `gcc` (gcc-defaults), dont l'époque dépasse celle de leur source, ne cachent plus leurs failles. Les images déjà connues sont inventoriées de nouveau une fois.
