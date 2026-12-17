#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
rhel-pqc-proof-demo :: CBOM validator

1. Built-in check (always, standard library only): CycloneDX 1.6 structure, the
   official enumerations for cryptoProperties, unique bom-refs, and that every
   reference (dependsOn, provides, cryptoRefArray, algorithmRef, ...) resolves.
2. Official JSON schema check (optional): if --schema-dir holds bom-1.6.schema.json,
   spdx.schema.json and jsf-0.82.schema.json and python3-jsonschema is installed.

Exit code 0 = every file valid, 1 = at least one problem.
"""
import argparse
import glob
import json
import os
import re
import sys

# Enumerations copied from the official CycloneDX 1.6 JSON schema (cyclonedx.org/schema/bom-1.6.schema.json)
COMPONENT_TYPES = {"application", "framework", "library", "container", "platform", "operating-system", "device",
                   "device-driver", "firmware", "file", "machine-learning-model", "data", "cryptographic-asset"}
ASSET_TYPES = {"algorithm", "certificate", "protocol", "related-crypto-material"}
PRIMITIVES = {"drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf", "key-agree",
              "kem", "ae", "combiner", "other", "unknown"}
EXEC_ENV = {"software-plain-ram", "software-encrypted-ram", "software-tee", "hardware", "other", "unknown"}
PLATFORMS = {"generic", "x86_32", "x86_64", "armv7-a", "armv7-m", "armv8-a", "armv8-m", "armv9-a", "armv9-m",
             "s390x", "ppc64", "ppc64le", "other", "unknown"}
MODES = {"cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr", "other", "unknown"}
PADDING = {"pkcs5", "pkcs7", "pkcs1v15", "oaep", "raw", "other", "unknown"}
FUNCTIONS = {"generate", "keygen", "encrypt", "decrypt", "digest", "tag", "keyderive", "sign", "verify",
             "encapsulate", "decapsulate", "other", "unknown"}
RCM_TYPES = {"private-key", "public-key", "secret-key", "key", "ciphertext", "signature", "digest",
             "initialization-vector", "nonce", "seed", "salt", "shared-secret", "tag", "additional-data",
             "password", "credential", "token", "other", "unknown"}
RCM_STATES = {"pre-activation", "active", "suspended", "deactivated", "compromised", "destroyed"}
PROTO_TYPES = {"tls", "ssh", "ipsec", "ike", "sstp", "wpa", "other", "unknown"}
PHASES = {"design", "pre-build", "build", "post-build", "operations", "discovery", "decommission"}
HASH_ALGS = {"MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-384", "SHA3-512", "BLAKE2b-256",
             "BLAKE2b-384", "BLAKE2b-512", "BLAKE3"}
COMPONENT_KEYS = {"type", "mime-type", "bom-ref", "supplier", "manufacturer", "authors", "author", "publisher", "group",
                  "name", "version", "description", "scope", "hashes", "licenses", "copyright", "cpe", "purl",
                  "omniborId", "swhid", "swid", "modified", "pedigree", "externalReferences", "properties",
                  "components", "evidence", "releaseNotes", "modelCard", "data", "cryptoProperties", "tags", "signature"}
ALG_KEYS = {"primitive", "parameterSetIdentifier", "curve", "executionEnvironment", "implementationPlatform",
            "certificationLevel", "mode", "padding", "cryptoFunctions", "classicalSecurityLevel", "nistQuantumSecurityLevel"}
CERT_KEYS = {"subjectName", "issuerName", "notValidBefore", "notValidAfter", "signatureAlgorithmRef",
             "subjectPublicKeyRef", "certificateFormat", "certificateExtension"}
RCM_KEYS = {"type", "id", "state", "algorithmRef", "creationDate", "activationDate", "updateDate", "expirationDate",
            "value", "size", "format", "securedBy"}
PROTO_KEYS = {"type", "version", "cipherSuites", "ikev2TransformTypes", "cryptoRefArray"}
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")


def check_builtin(doc):
    errs = []

    def err(msg):
        errs.append(msg)

    if doc.get("bomFormat") != "CycloneDX":
        err("bomFormat must be 'CycloneDX'")
    if doc.get("specVersion") != "1.6":
        err("specVersion must be '1.6'")
    if "serialNumber" in doc and not re.match(r"^urn:uuid:[0-9a-f-]{36}$", doc["serialNumber"]):
        err("serialNumber must be urn:uuid:<uuid>")
    meta = doc.get("metadata") or {}
    if "timestamp" in meta and not DATE_RE.match(meta["timestamp"]):
        err("metadata.timestamp is not RFC 3339 date-time")
    for lc in meta.get("lifecycles") or []:
        if lc.get("phase") not in PHASES:
            err("metadata.lifecycles phase %r not allowed" % lc.get("phase"))
    refs = set()
    comps = list(doc.get("components") or [])
    if meta.get("component"):
        comps_all = comps + [meta["component"]]
    else:
        comps_all = comps
    for c in comps_all:
        ref = c.get("bom-ref")
        if ref:
            if ref in refs:
                err("duplicate bom-ref %s" % ref)
            refs.add(ref)

    def ref_ok(r, where):
        if not isinstance(r, str) or not r:
            err("%s: reference must be a non-empty string" % where)
        elif r not in refs:
            err("%s: unresolved reference %s" % (where, r))

    for c in comps_all:
        where = c.get("bom-ref") or c.get("name")
        extra = set(c) - COMPONENT_KEYS
        if extra:
            err("%s: unknown component keys %s" % (where, sorted(extra)))
        if c.get("type") not in COMPONENT_TYPES:
            err("%s: component type %r not allowed" % (where, c.get("type")))
        if not c.get("name"):
            err("%s: component name required" % where)
        for p in c.get("properties") or []:
            if not isinstance(p.get("name"), str) or not isinstance(p.get("value", ""), str) or set(p) - {"name", "value"}:
                err("%s: property must be {name: string, value: string}" % where)
        for h in c.get("hashes") or []:
            if h.get("alg") not in HASH_ALGS or not re.match(r"^([a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}|[a-fA-F0-9]{96}|[a-fA-F0-9]{128})$", h.get("content", "")):
                err("%s: invalid hash" % where)
        cp = c.get("cryptoProperties")
        if c.get("type") == "cryptographic-asset" and not cp:
            err("%s: cryptographic-asset without cryptoProperties" % where)
        if not cp:
            continue
        extra = set(cp) - {"assetType", "algorithmProperties", "certificateProperties", "relatedCryptoMaterialProperties",
                           "protocolProperties", "oid"}
        if extra:
            err("%s: unknown cryptoProperties keys %s" % (where, sorted(extra)))
        if cp.get("assetType") not in ASSET_TYPES:
            err("%s: assetType %r not allowed" % (where, cp.get("assetType")))
        ap = cp.get("algorithmProperties")
        if ap is not None:
            if set(ap) - ALG_KEYS:
                err("%s: unknown algorithmProperties keys %s" % (where, sorted(set(ap) - ALG_KEYS)))
            for key, allowed in (("primitive", PRIMITIVES), ("executionEnvironment", EXEC_ENV),
                                 ("implementationPlatform", PLATFORMS), ("mode", MODES), ("padding", PADDING)):
                if key in ap and ap[key] not in allowed:
                    err("%s: %s %r not allowed" % (where, key, ap[key]))
            for fn in ap.get("cryptoFunctions") or []:
                if fn not in FUNCTIONS:
                    err("%s: cryptoFunction %r not allowed" % (where, fn))
            if "classicalSecurityLevel" in ap and (not isinstance(ap["classicalSecurityLevel"], int) or ap["classicalSecurityLevel"] < 0):
                err("%s: classicalSecurityLevel must be an integer >= 0" % where)
            q = ap.get("nistQuantumSecurityLevel")
            if q is not None and (not isinstance(q, int) or q < 0 or q > 6):
                err("%s: nistQuantumSecurityLevel must be an integer 0-6" % where)
        cert = cp.get("certificateProperties")
        if cert is not None:
            if set(cert) - CERT_KEYS:
                err("%s: unknown certificateProperties keys %s" % (where, sorted(set(cert) - CERT_KEYS)))
            for key in ("notValidBefore", "notValidAfter"):
                if key in cert and not DATE_RE.match(cert[key]):
                    err("%s: %s is not RFC 3339 date-time" % (where, key))
            for key in ("signatureAlgorithmRef", "subjectPublicKeyRef"):
                if key in cert:
                    ref_ok(cert[key], "%s.%s" % (where, key))
        rcm = cp.get("relatedCryptoMaterialProperties")
        if rcm is not None:
            if set(rcm) - RCM_KEYS:
                err("%s: unknown relatedCryptoMaterialProperties keys %s" % (where, sorted(set(rcm) - RCM_KEYS)))
            if "type" in rcm and rcm["type"] not in RCM_TYPES:
                err("%s: related material type %r not allowed" % (where, rcm["type"]))
            if "state" in rcm and rcm["state"] not in RCM_STATES:
                err("%s: state %r not allowed" % (where, rcm["state"]))
            if "size" in rcm and not isinstance(rcm["size"], int):
                err("%s: size must be an integer" % where)
            if "algorithmRef" in rcm:
                ref_ok(rcm["algorithmRef"], "%s.algorithmRef" % where)
        proto = cp.get("protocolProperties")
        if proto is not None:
            if set(proto) - PROTO_KEYS:
                err("%s: unknown protocolProperties keys %s" % (where, sorted(set(proto) - PROTO_KEYS)))
            if "type" in proto and proto["type"] not in PROTO_TYPES:
                err("%s: protocol type %r not allowed" % (where, proto["type"]))
            for suite in proto.get("cipherSuites") or []:
                if set(suite) - {"name", "algorithms", "identifiers"}:
                    err("%s: unknown cipherSuite keys" % where)
                for r in suite.get("algorithms") or []:
                    ref_ok(r, "%s.cipherSuites" % where)
            for r in proto.get("cryptoRefArray") or []:
                ref_ok(r, "%s.cryptoRefArray" % where)
    seen_dep = set()
    for d in doc.get("dependencies") or []:
        if set(d) - {"ref", "dependsOn", "provides"}:
            err("dependency %s has unknown keys" % d.get("ref"))
        ref_ok(d.get("ref"), "dependencies.ref")
        if d.get("ref") in seen_dep:
            err("dependency %s listed twice" % d.get("ref"))
        seen_dep.add(d.get("ref"))
        for key in ("dependsOn", "provides"):
            vals = d.get(key) or []
            if len(vals) != len(set(vals)):
                err("dependency %s: duplicate %s entries" % (d.get("ref"), key))
            for r in vals:
                ref_ok(r, "dependencies[%s].%s" % (d.get("ref"), key))
    return errs


def check_official(doc, schema_dir):
    path = os.path.join(schema_dir or "", "bom-1.6.schema.json")
    if not schema_dir or not os.path.isfile(path):
        return None, "official schema not downloaded (files/get-cyclonedx-schemas.sh)"
    try:
        import jsonschema
    except ImportError:
        return None, "python3-jsonschema not installed"
    store = {}
    for name in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"):
        p = os.path.join(schema_dir, name)
        if os.path.isfile(p):
            with open(p) as handle:
                sch = json.load(handle)
            store[name] = sch
            if sch.get("$id"):
                store[sch["$id"]] = sch
    root = store["bom-1.6.schema.json"]
    try:
        try:
            from referencing import Registry, Resource
            resources = [(k, Resource.from_contents(v, default_specification=__import__("referencing.jsonschema").jsonschema.DRAFT7))
                         for k, v in store.items()]
            validator = jsonschema.Draft7Validator(root, registry=Registry().with_resources(resources))
        except Exception:
            resolver = jsonschema.RefResolver(base_uri=root.get("$id", ""), referrer=root, store=store)
            validator = jsonschema.Draft7Validator(root, resolver=resolver)
        problems = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
    except Exception as exc:  # validator setup problems are reported, not fatal
        return None, "official schema check unavailable: %s" % exc
    if problems:
        return False, "; ".join("%s: %s" % ("/".join(map(str, e.path)), e.message[:120]) for e in problems[:5])
    return True, "valid against the official CycloneDX 1.6 JSON schema"


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("paths", nargs="+", help="CBOM files or folders containing *.cbom.cdx.json")
    ap.add_argument("--schema-dir", default=None)
    args = ap.parse_args()
    files = []
    for p in args.paths:
        files += sorted(glob.glob(os.path.join(p, "*.cbom.cdx.json"))) if os.path.isdir(p) else [p]
    if not files:
        print("FAIL no CBOM files found in %s" % ", ".join(args.paths))
        return 1
    bad = 0
    official_used = False
    for f in files:
        try:
            with open(f) as handle:
                doc = json.load(handle)
        except Exception as exc:
            print("FAIL %s: not JSON (%s)" % (f, exc))
            bad += 1
            continue
        errs = check_builtin(doc)
        ok_official, note = check_official(doc, args.schema_dir)
        official_used = official_used or ok_official is not None
        comps = doc.get("components") or []
        crypto = [c for c in comps if c.get("type") == "cryptographic-asset"]
        label = os.path.join(os.path.basename(os.path.dirname(f)), os.path.basename(f))
        if errs or ok_official is False:
            bad += 1
            print("FAIL %s" % label)
            for e in errs[:10]:
                print("     - %s" % e)
            if ok_official is False:
                print("     - official schema: %s" % note)
        else:
            print("PASS %-34s CycloneDX %s, %3d components, %3d crypto assets, %3d dependency entries%s" % (
                label, doc.get("specVersion"), len(comps), len(crypto), len(doc.get("dependencies") or []),
                "" if ok_official is None else ", official schema OK"))
    scope = "built-in CycloneDX 1.6 rules" + (" + official JSON schema" if official_used else "")
    print("%s: %d/%d CBOM files valid (%s)" % ("ALL VALID" if not bad else "INVALID", len(files) - bad, len(files), scope))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
