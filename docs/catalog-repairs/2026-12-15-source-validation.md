# December 15 catalog source review

[Issue #54](https://github.com/TnTBass/UpgradeBrief/issues/54) and Paperclip EXP-42 traced the failed refresh to the reviewed KB4966 content gate. The repair run retained the accepted catalog after finding additional source changes that required review. Implementation starts at `d380ca719a1afa92e62c183161af8310f9df8d67`.

All five normalized official pages matched the [December 15 Actions capture](https://github.com/TnTBass/UpgradeBrief/actions/runs/49682926253/artifacts/16945868679) and [pinned repair evidence](https://github.com/TnTBass/UpgradeBrief/blob/536aa569cc0d081fee715f9b432d9dac7d097d59/docs/catalog-repairs/1811ff8185c0eb3aec12d5bf71df2727e09a31774aca35c0eeb07941418a0a6a.json) byte for byte. The capture is timestamped December 16 at 00:31:22 UTC. Exact before and after SHA-256 values are in the [regression fixture](../../scripts/fixtures/catalog-repair/2026-12-15-source-review.json).

| Source | Reviewed result |
| --- | --- |
| [KB4966](https://www.veeam.com/kb4966) | VBR 12.3.2 P5, build `12.3.2.5029`, supplies the patched Linux helper image and Linux recovery-media ISO. Redeploy any persistent helper appliances after patching and replace pre-update recovery media. The 12.3 affected build range ends immediately before P5. The Azure database alternative applies to helpers recorded as `13.1.2.57`. The 13.0.3 upgrade, 13.1 kernel/private-fix and Cloud Connect procedures, 13.2 platform fix, and embedded VRO private-fix guidance retain their own conditions. [KB2680](https://www.veeam.com/kb2680) and [KB4696](https://www.veeam.com/kb4696) corroborate P5. |
| [KB4856](https://www.veeam.com/kb4856) | The VSPC 9.4.0.37477 section adds dependency updates. The inventory gate requires an exact before fingerprint, both exact after fingerprints, and unchanged CVE and catalog models. The six existing CVEs are retained. The scoped inventory fingerprint changes from `c73d91235589f32586f7859ce2bad2dbec4155d0f1abeffa23f5183f1cda463e` to `0633d216a449ca5371ba648d04f741576f17eb7931fa4a0e2f19e195a263d2fc`. |
| [KB4948](https://www.veeam.com/kb4948) | The labelled Last Modified date advances from December 1 to December 15. Existing date equivalence handles it and the tests require publication-date and remediation changes to fail continuity. |
| [KB4951](https://www.veeam.com/kb4951) | The Product metadata adds version 13. The maintained Veeam ONE parser still produces the same nine CVEs, branch scopes, and fixed build `13.1.0.7940`. |
| [KB4981](https://www.veeam.com/kb4981) | Dedicated VRO advisory for CVE-2026-105478. It applies to version 13 builds through `13.1.0.483` inclusive. The fixed build is `13.1.2.25`, corroborated by [KB4358](https://www.veeam.com/kb4358). The separate embedded-component finding from KB4966 retains its own instructions at that build. |

The KB4966 P5 transition requires maintained review. The staged policy names the reviewed fingerprint, and the refresh installs the accepted page state and baseline together after validation. Automatic repair continues to reject private-fix withdrawals and unreviewed changes to mitigation, component scope or patch boundaries. The [November component review](2026-11-19-component-redeployment.md) records the previous procedure checks.

## VSPC upgrade guidance

The initial atomic refresh passed source continuity and stopped when KB4464 recommended build `9.4.0.37477` and the configured upgrade guide still targeted 9.3. The official 9.4 guide supports upgrading from 9.3 but names `9.2.1.3875` as the 9.2 prerequisite. KB4464 and KB4788 list `9.2.1.33875`. [Version 9.4 upgrade guide](https://helpcenter.veeam.com/docs/vac/deployment/upgrade.html?ver=9.4) · [KB4464](https://www.veeam.com/kb4464) · [KB4788](https://www.veeam.com/kb4788)

The adapter uses the exact reviewed 9.4 guide for the 9.3 → 9.4 hop. Older documented routes still use the [version 9.3 upgrade guide](https://helpcenter.veeam.com/docs/vac/deployment/upgrade.html?ver=9.3), including the existing 9.1 intermediate for 9.0 deployments. Those routes continue from the documented 9.3 Patch 1 hop to 9.4. A new 9.2 → 9.4 direct route requires corrected vendor guidance. Other unrecognized upgrade targets continue to fail validation.

## Local verification

The production-mode local refresh completed at the catalog assembly timestamp `2026-12-16T01:36:49.873Z`. All six partitions validated and the atomic shadow comparison passed. The run fetched 68 security article pages, 72 VSPC inventory pages, 10 release documents and 14 official VSPC CVE records. The accepted page states and baselines were installed together. The [generated snapshot](../../src/data/catalog.snapshot.json) has catalog SHA-256 `b33c2fc68cd7a9735fb1f9e21976e87c827240b43a5be4c3700b949934fac991` and refresh policy SHA-256 `0651a496dc541f73c5a04025abfe4719774bed819235825c594102a8b90c7465`.

The generated diff adds the VBR and Enterprise Manager P5 build entries, VSPC 9.4, and the single KB4981 finding. It updates the KB4966 VBR finding and generates nine VSPC 9.4 routes. The catalog retains every previous security finding, including the separate KB4966 VRO remediation. KB4856 retains its six CVEs and prior catalog fingerprint.

The local `npm run verify:catalog-repair` gate passed all 38 checks on the generated snapshot, including 127 application tests. Exact-commit GitHub verification and production hash readback remain release steps.

A second run of the production command from the committed snapshot assembled at `2026-12-16T01:46:13.843Z`. It validated all four transaction groups and passed the atomic shadow comparison. The releases, findings, upgrade paths and reviewed page states matched the committed snapshot exactly. The repeat run retained the same policy SHA-256 and produced catalog SHA-256 `b3b98086bdc973898a63b3e592b25a8a852cae4f7203c45b61301141d9a6704d` with the new observation timestamps.

## Independent review

Claude reviewed `9d0236922aaf74762770c4392b2ea21cacfc81ce` against `d380ca7`, and Gemini reviewed the implementation diff and generated KB4966 and KB4981 findings. Neither found a blocker.

- The review worktree lacked application dependencies. The coordinator reran the full gate with dependencies and ran the 63 [lookup tests](../../src/lib/lookup.test.ts) directly. Both runs passed.
- New KB4966 applicability or a changed 9.4 guide or target requires new vendor evidence. The [component transition check](../../scripts/lib/component-advisory.mjs#L179) and [VSPC route adapter](../../scripts/lib/vspc-upgrade-paths.mjs#L39) continue to stop on unreviewed changes. Review the new advisory or route when Veeam publishes it.
- The coordinator verified that the generated catalog registers the 9.4 guide to VSPC, contains its source revisions, and matches the current refresh policy hash. [Source provenance validation](../../scripts/lib/catalog-provenance.mjs#L87)

## December 16 repeat failure

[Run 49832185501](https://github.com/TnTBass/UpgradeBrief/actions/runs/49832185501) failed on `d380ca719a1afa92e62c183161af8310f9df8d67`, still the tip of GitHub main at this review. Its source-review artifact reports `REVIEWED_ARTICLE_CONTENT_CHANGED` for KB4966. All five before/after pairs matched the pinned capture exactly. The pinned JSON has SHA-256 `acb48e6d193ef9bd9f8478f39b287231b131f4996b8e66666c6725ba736b65de`. The repeat run's `review.json` has SHA-256 `9e8a945eb5dd63366a1569f32d332e6b7f5dbab9a6de26cece13816793ef718e`.

Fresh official captures of all five pages differed from the pinned after-text by just the labelled Last Modified date, from December 15 to December 16. The [fixture manifest](../../scripts/fixtures/catalog-repair/2026-12-15-source-review.json) records all three normalized article fingerprints and the fresh KB4856 inventory fingerprint. Fresh KB2680 and KB4696 corroborated the VBR P5 build, and KB4358 corroborated the KB4981 fixed build.

An offline replay from the prepared snapshot passed security feed continuity for all five pages. VSPC inventory initially rejected the KB4856 date change with `ARTICLE_CVE_EVIDENCE_CHANGED`. The repair adds the exact KB4856 inventory and article hash pair for this transition. The replay now passes with all six CVEs and the same catalog fingerprint. Tests reject a modified dependency entry, check that the fresh KB4951 source still yields all nine Veeam ONE CVEs, and verify that the labelled date equivalence advances page and baseline fingerprints together while preserving the substantive KB4966 and KB4981 policy fingerprints.

All six requested targeted suites and the full local verification gate passed, including 127 application tests across 11 files. The [generated snapshot](../../src/data/catalog.snapshot.json) adds three releases, adds the KB4981 finding, updates the KB4966 VBR finding, and replaces seven VSPC 9.3 target routes with 9.4 routes while adding two 9.3-to-9.4 routes. No security findings were removed. Its full diff against `d380ca7` is available with `git diff d380ca7 HEAD -- src/data/catalog.snapshot.json`.

The committed catalog retains the provenance and policy hash of the prior validated refresh. The source-review change produces policy SHA-256 `e17424aea1173dbefed4c0333bc48c698d98e99dea2727f35b6d7203cc54e760`. The separately authorized live refresh is the gate that can install fresh accepted page states, baselines, inventory evidence, and catalog provenance under that policy. Exact-commit GitHub verification, publication, and production commit/hash readback remain pending.

## Authorized live refresh

The operator-authorized `npm run refresh:catalog -- --live --atomic` ran on `03627e45c34ea43b816151a3ace3a2fe4e114663`. At `2026-12-16T23:03:04.748Z` it stopped during source discovery with `UNKNOWN_SOURCE_OWNERSHIP` for the new [Veeam Data Cloud article KB4988](https://www.veeam.com/kb4988). No catalog or baseline changes were installed. The five EXP-42 pages matched their December 16 fixture hashes exactly.

The local evidence is in `artifacts/catalog-repair/exp-42/live-source-review.json` with SHA-256 `599bd81801efcc4e3b483e7d0fae50812d13d3d63a2b1b83db26634343bc1acf`. The normalized KB4988 text has SHA-256 `f5577a89f22aba56f7b87b89044125a2e2af7ae1795e7498ae8cfaf1cf3f6e61`. Review KB4988's product scope and classification before retrying the live gate.

## December 17 KB4988 follow-up

The operator authorized the KB4988 classification review and another live refresh. The [official KB4988 revision](https://www.veeam.com/kb4988) limits its scope to the hosted Veeam Data Cloud service and adds a link to [KB4989](https://www.veeam.com/kb4989) for Windows-deployed products. The catalog explicitly classifies KB4988 as out of scope and recognizes the affected service by the advisory heading. A broad service-name match picked up unrelated page text on five existing articles during the first retry. Regression checks cover that boundary and confirm that tracked product metadata still blocks the exclusion.

The [normalized KB4988 capture](../../scripts/fixtures/catalog-repair/2026-12-17-kb4988.txt), excluding its terminal newline, has SHA-256 `9aa608cc52e242cdfac426ace9fbd6084f7cb525437454559f6465c33d20f8a7`. The revised change passed all 38 local checks.

The final atomic retry cleared KB4988 and stopped during discovery on the single finding `UNKNOWN_SOURCE_OWNERSHIP` for KB4989 at `2026-12-17T14:11:33.924Z`. Discovery observed five tracked product families. The catalog and baselines stayed at their accepted revisions. The local report `artifacts/catalog-repair/exp-42/live-source-review-kb4988-final.json` has SHA-256 `cba46e945c058ab0aa00a09a9592d0f8564e357fbb96ca6c0a69c7529ddc9773`. KB4989 needs its own product scope and classification review before another live retry.
