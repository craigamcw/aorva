# Historical security integration

Source: `da957f997765e32a163a5f7b95a5fa00a6159468` (review 36), based on `c0db96b695ec0c9360d2b8df408cd17242be5009`.

Main's migrations 001–034 are retained. Research migrations 034–039 are copied byte-for-byte as 035–040 respectively; original numbering in historical comments and evidence refers to the source branch, not the integrated migration registry. The historical evidence is not proof of integrated validation. The migration registry and RR regression expectations are updated; the temporal model is added to CI. Main's RR execution gate remains disabled. Historical research snapshots with divergent migration checksums are not supported by this integration without a separately designed and validated upgrade path. Comparative experiments remain on their original branch. No independent review or integrated CI result is claimed by this commit.
