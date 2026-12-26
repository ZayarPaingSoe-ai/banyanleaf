# BanyanLeaf Trademark & Trust-Anchor Policy

The software in this repository is licensed under the **Apache License 2.0** ([LICENSE-APACHE](LICENSE-APACHE)), and the specifications, schemas, and DRR guidance content are dedicated to the public domain under **CC0 1.0 Universal** ([LICENSE-CC0](LICENSE-CC0)).

Neither license grants trademark rights or trust-root endorsement rights. This policy clarifies how the **BanyanLeaf** name, the **`.blpack`** and **`.bllang`** format designations, and official trust anchors may be used.

---

## 1. Protected Names & Distinctions

- **BanyanLeaf** — Name of the open-source DRR pack specification, reference CLI, and governance project.
- **`.blpack` / `.bllang`** — Open file format extensions identifying verified base hazard manuals and language/audio overlays conforming to [SPEC.md](SPEC.md).
- **Official Trust Anchor** — Any Root key set or coalition `trust-list.json` formally published and maintained by the BanyanLeaf governance stewards under a 2-of-3 Root quorum.

---

## 2. Permitted Uses (No Prior Permission Required)

You **may**:
1. Fork, modify, package, and redistribute the BanyanLeaf source code under Apache-2.0.
2. Freely adapt, translate, and republish CC0-1.0 specifications and DRR guidance content.
3. Produce and consume `.blpack` and `.bllang` archives using your **own independent Root keys, issuer keys, and trust lists**, and accurately state that your tool or pack is **"compatible with the BanyanLeaf `.blpack` / `.bllang` format"**.
4. Make truthful nominative references to BanyanLeaf in academic research, humanitarian evaluations, documentation, and interoperability reports.

---

## 3. Prohibited Uses

You **may not**:
1. Claim or imply that an independent fork, modified pack, or third-party trust list is **"official BanyanLeaf"**, endorsed by, or affiliated with BanyanLeaf maintainers or coalition Root keyholders without written authorization.
2. Embed or advertise an official BanyanLeaf `issuer_id` or Root identity for packs that have not been signed by that authorized issuer key and verified under an authorized 2-of-3 Root trust list.
3. Distribute unverified, draft, machine-translated, or synthetic sample packs (`SAMPLE DATA - NOT FOR LIVE DISPATCH`) under branding that misleads responders or affected communities into believing the content is live, field-approved medical or evacuation guidance.
4. Use the **BanyanLeaf** name as the primary brand of a closed-source, proprietary, or telemetry-collecting fork in a manner likely to confuse humanitarian users or donors.

---

## 4. Open Format vs. Trust Endorsement

Anyone can implement the BanyanLeaf format independently without asking permission. **Format compliance** guarantees interoperability with Android 11+ / SQLite 3.28 readers; **trust endorsement** exists solely when a pack passes cryptographic verification against a coalition's explicitly configured Root public keys and `trust-list.json`.

---

## 5. Questions & Reporting Misuse

If you suspect unauthorized impersonation of an issuer identity or misleading distribution of unverified emergency guidance using the BanyanLeaf name, report it via the project's governance contact channel or public issue tracker.
