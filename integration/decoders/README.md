# Decoders — intentionally none

**No custom decoder file is required or installed for the re-injected
STIX/TAXII enrichment event.** This directory is kept empty (apart from this
note) on purpose; the installer does not add anything to
`/var/ossec/etc/decoders/`.

## Why

The custom integration re-injects an enriched event into the manager queue in
the form

```
1:stix-taxii:{"integration":"stix-taxii","threat":"STIX/TAXII IOC match","stix_taxii":{...}}
```

Wazuh v4.14.11 already ships a decoder that parses exactly this:

```xml
<!-- /var/ossec/ruleset/decoders/0006-json_decoders.xml -->
<decoder name="json">
  <prematch>^{\s*"</prematch>
  <plugin_decoder>JSON_Decoder</plugin_decoder>
</decoder>
```

The built-in `JSON_Decoder` plugin (`src/analysisd/decoders/plugins/json_decoder.c`)
splits nested objects into dotted dynamic fields (`stix_taxii.match`,
`stix_taxii.value`, ...), so rule **100790** only needs:

```xml
<decoded_as>json</decoded_as>
<field name="integration">^stix-taxii$</field>
<field name="stix_taxii.match">^true$</field>
```

This is the same pattern used by the official Wazuh MISP integration
(`integrations/misp/ruleset/rules/custom_misp_rules.xml` in
<https://github.com/wazuh/integrations>): it also ships **only** a rules file,
no decoder, and relies on the built-in JSON decoder.

## Why not ship a "just in case" decoder?

Verified in `src/analysisd/decoders/decode-xml.c`: when a decoder file listed in
`ossec.conf` contains no `<decoder>` elements, `ReadDecodeXML()` reports
`XML_ELEMNULL` and `wazuh-analysisd` refuses to start (`CONFIG_ERROR`). A
comments-only decoder file would therefore break the manager.

A custom decoder that also uses `<plugin_decoder>JSON_Decoder</plugin_decoder>`
would be dead code at best (the built-in `json` decoder is loaded from
`ruleset/decoders/` before `etc/decoders/`) and could change
`<decoded_as>` semantics at worst. If the built-in JSON decoder is ever
removed/renamed in a future Wazuh version, add this file back as
`/var/ossec/etc/decoders/50-stix-taxii_decoders.xml` and change rule 100790 to
`<decoded_as>stix-taxii-json</decoded_as>`:

```xml
<decoder name="stix-taxii-json">
  <prematch>^{\s*"integration"\s*:\s*"stix-taxii"</prematch>
  <plugin_decoder>JSON_Decoder</plugin_decoder>
</decoder>
```

(That is documented here only as an escape hatch; do not install it on a stock
Wazuh 4.14.x manager.)
