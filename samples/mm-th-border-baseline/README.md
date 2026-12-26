# Myanmar–Thailand Border Baseline Pilot (`mm-th-border-baseline`)

> **WARNING — SAMPLE DATA - NOT FOR LIVE DISPATCH**  
> Shelter coordinates, phone numbers, capacities, and compiled demonstration fixtures in this directory are **synthetic test fixtures** dedicated to the public domain under [CC0 1.0 Universal](../../LICENSE-CC0). They are provided strictly for software verification, interoperability testing, and workflow demonstration. Do **not** use shelter entries for live emergency dispatch or operational routing.

Real disaster manuals and verified translations published by partner agencies (e.g., WHO, IFRC/Red Cross, national health authorities) may remain licensed under **CC BY 4.0** to preserve institutional attribution.

## Contents

- `blpack_src/` — English (`en`) multi-hazard baseline source:
  - Severe bleeding & basic trauma first aid (`first_aid`, `trauma`)
  - Safe drinking water & oral rehydration (ORS) (`safe_water`, `waterborne_hygiene`)
  - Emergency evacuation & shelter checklist (`evacuation`, `shelter`, `flood`, `landslide`)
  - Waterborne & camp hygiene basics (`waterborne_hygiene`, `safe_water`)
  - `shelters.csv` — 4 synthetic border-region rows tagged `SAMPLE DATA - NOT FOR LIVE DISPATCH`
  - `aliases.csv` — English and cross-border Romanized aliases
- `bllang_src/` — Bilingual Thai (`th`) and Burmese (`my`) overlay source:
  - 8 verified Markdown translation files (`translations/`)
  - Localized & Romanized search aliases (`aliases.csv`)
  - 6 low-bitrate emergency phrasebook clips (`phrasebook.csv` + `audio/*.opus`) using valid RFC 7845 Ogg Opus containers (`<= 32 KB` each)
