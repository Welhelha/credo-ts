---
'@credo-ts/didcomm': minor
---

`basicMessages.sendMessage` takes an optional `lang` argument, the language of the message contents. Basic Message 2.0 sends it as the `lang` header and Basic Message 1.0 as the `~l10n` locale.

Breaking: Basic Message 1.0 no longer sends `~l10n: { locale: 'en' }` by default. Credo does not know the language of the contents, so a message gives a language only when the caller sets one.
