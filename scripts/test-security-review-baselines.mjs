import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createSecurityReviewBaseline, normalizeSecurityReviewText, reconcileSecurityReviewBaselines, writeSecurityReviewReport } from './lib/security-review-baselines.mjs'
import { assertSecurityFeedCoverage, assertSecurityFeedPageStateContinuity, assertSecurityFeedRouteContinuity, buildSecurityArticleClassifications, extractCveIds, extractSecurityArticleScope, fingerprintSecurityArticleContent } from './lib/security-feed-coverage.mjs'
import { REVIEWED_SECURITY_CLASSIFICATIONS, REVIEWED_SECURITY_OBSERVATION_POLICY, normalizeReviewedSecurityMainArticle, observeReviewedSecurityArticle } from './lib/reviewed-security-advisories.mjs'
import { securityClassificationOverrides } from './lib/catalog-refresh-registry.mjs'

function scenario(id, before, after, scope = { productIds: ['vbr'], hasOutOfScopeProduct: true }) {
  const baseline = createSecurityReviewBaseline(id, before)
  const previous = { articleId: id, ...scope, contentFingerprint: baseline.contentFingerprint }
  const next = { ...previous, contentFingerprint: fingerprintSecurityArticleContent(after) }
  const input = { baselines: { schemaVersion: 1, articles: { [id]: baseline } }, previousStates: [previous], states: [next], texts: { [id]: after } }
  return { input, review: reconcileSecurityReviewBaselines(input), next }
}

const header = 'Reviewed article KB ID: 4924 Product: Veeam Backup & Replication Veeam Backup for AWS Published: 2026-09-09 Last Modified: 2026-09-09'
const before = `${header} Purpose Upgrade version 1.2 by 2026-10-01. Change the affected password.`
const renamed = before.replace('Veeam Backup for AWS', 'Veeam Plug-In for AWS').replace('Last Modified: 2026-09-09', 'Last Modified: 2026-09-23')
const safe = scenario('kb4924', before, renamed)
assert.deepEqual(safe.review.equivalentChanges, ['kb4924'])
assert.deepEqual(assertSecurityFeedPageStateContinuity(safe.review.continuityStates, [safe.next]), [safe.next])
assert.equal(safe.input.previousStates[0].contentFingerprint, fingerprintSecurityArticleContent(before), 'Must not mutate accepted snapshot state')

// Subsequent runs continue from the new raw fingerprint, with the same comparison fingerprint.
const repeat = reconcileSecurityReviewBaselines({ ...safe.input, baselines: safe.review.next, previousStates: [safe.next] })
assert.deepEqual(repeat.equivalentChanges, [])
assert.equal(repeat.next.articles.kb4924.contentFingerprint, safe.next.contentFingerprint)

for (const [id, oldName, newName, metadataOnly] of [
  ['kb4261', 'Veeam Plug-In for Microsoft Azure', 'Veeam Backup for Microsoft Azure', true],
  ['kb4374', 'Veeam Backup for Google Cloud', 'Veeam Plug-In for Google Cloud', false],
  ['kb4712', 'Veeam Backup for AWS', 'Veeam Plug-In for AWS', false],
  ['kb4712', 'Veeam Backup for Google Cloud', 'Veeam Plug-In for Google Cloud', false],
]) {
  const text = `Title KB ID: ${id.slice(2)} Product: ${oldName} Published: 2025-01-01 Last Modified: 2025-01-01 Purpose ${oldName} issue.`
  const replacement = metadataOnly ? text.replace(oldName, newName) : text.replaceAll(oldName, newName)
  assert.equal(normalizeSecurityReviewText(id, text), normalizeSecurityReviewText(id, replacement))
  if (metadataOnly) assert.notEqual(normalizeSecurityReviewText(id, text), normalizeSecurityReviewText(id, text.replaceAll(oldName, newName)))
}
assert.notEqual(normalizeSecurityReviewText('kb9999', before), normalizeSecurityReviewText('kb9999', renamed), 'No global naming equivalence')
assert.notEqual(normalizeSecurityReviewText('kb4924', before + ' Veeam Backup for AWS'), normalizeSecurityReviewText('kb4924', before + ' Veeam Plug-In for AWS'), 'AWS rule is metadata-only for KB4924')

for (const after of [
  renamed.replace('1.2', '1.3'),
  renamed.replace('2026-10-01', '2026-11-01'),
  renamed.replace('Change the affected password.', 'No password change is required.'),
  renamed + ' CVE-2026-12345',
  renamed + ' Severity: Critical',
  renamed.replace('Veeam Backup & Replication', 'Veeam ONE'),
  renamed.replace('Published: 2026-09-09', 'Published: 2026-09-10'),
  renamed.replace('Upgrade version', 'Do not upgrade version'),
]) {
  const changed = scenario('kb4924', before, after)
  assert.deepEqual(changed.review.equivalentChanges, [])
  assert.throws(() => assertSecurityFeedPageStateContinuity(changed.review.continuityStates, [changed.next]), /Security feed coverage failed/)
}

// Known naming differences never excuse product-scope changes or missing pages.
assert.throws(() => assertSecurityFeedPageStateContinuity(safe.review.continuityStates, [{ ...safe.next, productIds: ['veeam-one'] }]), /Security feed coverage failed/)
assert.throws(() => assertSecurityFeedPageStateContinuity(safe.review.continuityStates, []), /Security feed coverage failed/)
assert.throws(() => assertSecurityFeedPageStateContinuity(
  [{ ...safe.input.previousStates[0], observedCveIds: ['CVE-2026-10001'] }],
  [{ ...safe.next, observedCveIds: ['CVE-2026-10001', 'CVE-2026-10002'] }],
  { allowInventoryExpansion: false },
), /Security feed coverage failed/, 'Live refresh must review changed inventory text even when its CVE set expands')
for (const name of ['Veeam Plug-In for AWS', 'Veeam Plug-In for Google Cloud', 'Veeam Plug-In for Microsoft Azure']) {
  assert.equal(extractSecurityArticleScope(`<h1>${name}</h1><p>Security fix.</p>`).hasOutOfScopeProduct, true)
}

const missing = reconcileSecurityReviewBaselines({ ...safe.input, baselines: { schemaVersion: 1, articles: {} } })
assert.deepEqual(missing.equivalentChanges, [], 'A missing baseline cannot approve changed content')
assert.throws(() => assertSecurityFeedPageStateContinuity(missing.continuityStates, [safe.next]), /Security feed coverage failed/)
const corrupted = structuredClone(safe.input)
corrupted.baselines.articles.kb4924.normalizedText += ' hidden edit'
assert.throws(() => reconcileSecurityReviewBaselines(corrupted), /baseline is inconsistent/)
const mismatched = structuredClone(safe.input)
mismatched.previousStates[0].contentFingerprint = fingerprintSecurityArticleContent('another accepted source')
assert.throws(() => reconcileSecurityReviewBaselines(mismatched), /baseline is inconsistent/)

// Informational policies retain their independently reviewed fingerprint anchor.
const policyFingerprint = fingerprintSecurityArticleContent(before)
const policyInput = {
  ...safe.input,
  baselines: { schemaVersion: 1, articles: { kb4924: createSecurityReviewBaseline('kb4924', before, policyFingerprint) } },
  policies: { kb4924: { contentFingerprint: policyFingerprint } },
}
const policyReview = reconcileSecurityReviewBaselines(policyInput)
assert.equal(policyReview.acceptedFingerprints.kb4924, safe.next.contentFingerprint)
assert.throws(() => reconcileSecurityReviewBaselines({ ...policyInput, policies: { kb4924: { contentFingerprint: fingerprintSecurityArticleContent('unreviewed anchor') } } }), /baseline is inconsistent/)
assert.deepEqual(observeReviewedSecurityArticle('kb4924', renamed, { equivalentFingerprint: policyReview.acceptedFingerprints.kb4924 }).observedCves, [])
assert.throws(() => observeReviewedSecurityArticle('kb4924', renamed + ' CVE-2026-12345', { equivalentFingerprint: policyReview.acceptedFingerprints.kb4924 }), /changed/)
assert.equal(assertSecurityFeedCoverage({
  articles: [{ id: 'kb4924', type: 'security', url: '/kb4924', seoTitle: 'Veeam Backup & Replication', product: [{ title: 'Veeam Backup & Replication' }] }],
  classifications: { kb4924: { ...REVIEWED_SECURITY_CLASSIFICATIONS.kb4924, contentFingerprint: policyReview.acceptedFingerprints.kb4924 } },
  articlePages: { kb4924: { content: renamed, observedCves: [] } },
  parsedCoverage: [], catalog: { securityFindings: [] },
}).report.ok, true, 'Reconciled fingerprint must also pass the independent informational coverage gate')

// An explicit reviewed-policy transition must match fetched bytes exactly;
// accepted baseline and page-state evidence remain immutable until publication.
const policyTransitionInput = { ...safe.input, policies: { kb4924: { contentFingerprint: safe.next.contentFingerprint } } }
assert.throws(() => reconcileSecurityReviewBaselines(policyTransitionInput), /inconsistent/)
const policyTransition = reconcileSecurityReviewBaselines({ ...policyTransitionInput, allowReviewedPolicyTransition: true })
assert.deepEqual(assertSecurityFeedPageStateContinuity(policyTransition.continuityStates, [safe.next]), [safe.next])
assert.equal(policyTransitionInput.baselines.articles.kb4924.normalizedText, before)
assert.throws(() => reconcileSecurityReviewBaselines({ ...policyTransitionInput, allowReviewedPolicyTransition: true, policies: { kb4924: { contentFingerprint: fingerprintSecurityArticleContent('different source text') } } }), /inconsistent/)

// Dedicated advisory revisions use the same explicit, exact-content review path.
const privateFixBefore = 'Reviewed article KB ID: 4966 Product: Veeam Backup & Replication Published: 2026-11-06 Last Modified: 2026-11-06 CVE-2026-98432 Private fix pending.'
const privateFixAfter = 'Reviewed article KB ID: 4966 Product: Veeam Backup & Replication Published: 2026-11-06 Last Modified: 2026-11-11 CVE-2026-98432 Install the private fix on 12.3.2.4934.'
const dedicated = scenario('kb4966', privateFixBefore, privateFixAfter)
assert.throws(() => assertSecurityFeedPageStateContinuity(dedicated.review.continuityStates, [dedicated.next]), /Security feed coverage failed/)
const dedicatedInput = {
  ...dedicated.input,
  policies: { kb4966: { classification: 'dedicated', contentFingerprint: dedicated.next.contentFingerprint } },
  allowReviewedPolicyTransition: true,
}
const dedicatedReview = reconcileSecurityReviewBaselines(dedicatedInput)
assert.deepEqual(assertSecurityFeedPageStateContinuity(dedicatedReview.continuityStates, [dedicated.next]), [dedicated.next])
assert.equal(dedicatedReview.acceptedFingerprints.kb4966, dedicated.next.contentFingerprint)
assert.equal(dedicated.input.baselines.articles.kb4966.normalizedText, privateFixBefore)
assert.throws(() => reconcileSecurityReviewBaselines({ ...dedicatedInput, allowReviewedPolicyTransition: false }), /inconsistent/)
assert.throws(() => reconcileSecurityReviewBaselines({
  ...dedicatedInput,
  states: [{ ...dedicated.next, contentFingerprint: fingerprintSecurityArticleContent(privateFixAfter + ' Unreviewed change.') }],
  texts: { kb4966: privateFixAfter + ' Unreviewed change.' },
}), /inconsistent/)
for (const [after, accepted] of [
  [privateFixAfter.replace('2026-11-11', '2026-11-12'), true],
  [privateFixAfter.replace('12.3.2.4934', '12.3.2.9999'), false],
]) {
  const state = { ...dedicated.next, contentFingerprint: fingerprintSecurityArticleContent(after) }
  const review = reconcileSecurityReviewBaselines({
    ...dedicatedInput, baselines: dedicatedReview.next, previousStates: [dedicated.next],
    states: [state], texts: { kb4966: after },
  })
  if (accepted) assert.deepEqual(assertSecurityFeedPageStateContinuity(review.continuityStates, [state]), [state])
  else assert.throws(() => assertSecurityFeedPageStateContinuity(review.continuityStates, [state]), /Security feed coverage failed/)
}
assert.throws(() => assertSecurityFeedPageStateContinuity(dedicatedReview.continuityStates, [{ ...dedicated.next, productIds: ['vro'] }]), /Security feed coverage failed/)

// Existing extraction ignores page furniture, while new mitigation remains significant.
assert.equal(normalizeReviewedSecurityMainArticle('<nav>New navigation</nav><h1>Article</h1><p>Keep this guidance.</p>'), 'Article Keep this guidance.')

const directory = await mkdtemp(join(tmpdir(), 'security-review-test-'))
try {
  const after = renamed.replace('Change the affected password.', 'Rotate every affected password. <script>alert(1)</script>')
  const report = await writeSecurityReviewReport({
    directory, baselines: safe.input.baselines, texts: { kb4924: after },
    catalog: { securityFindings: [{ id: 'finding-1', sourceIds: ['kb4924'] }] },
    error: new Error('Changed source'), summaryPath: join(directory, 'summary.md'),
  })
  assert.equal(report.ok, false)
  assert.equal(report.changes[0].before, before)
  assert.equal(report.changes[0].after, after)
  assert.deepEqual(report.changes[0].affectedFindingIds, ['finding-1'])
  assert.match(report.changes[0].diff.after, /Rotate every affected password/)
  assert.equal(JSON.parse(await readFile(join(directory, 'review.json'), 'utf8')).changes[0].disposition, 'review-required')
  const markdown = await readFile(join(directory, 'review.md'), 'utf8')
  assert.match(markdown, /previous catalogue and accepted baselines are retained/)
  assert(!markdown.includes('<script>'), 'Vendor text must not inject HTML into review summaries')
  assert.equal(await readFile(join(directory, 'summary.md'), 'utf8'), markdown)
} finally {
  await rm(directory, { recursive: true, force: true })
}

// Every committed baseline must still match the catalogue and reviewed policy.
const persisted = JSON.parse(await readFile(new URL('./data/security-review-baselines.json', import.meta.url), 'utf8'))
const catalog = JSON.parse(await readFile(new URL('../src/data/catalog.snapshot.json', import.meta.url), 'utf8'))
const ids = new Set(Object.keys(persisted.articles))
reconcileSecurityReviewBaselines({ baselines: persisted, previousStates: catalog.securityFeedPageStates,
  states: catalog.securityFeedPageStates.filter(s => ids.has(s.articleId)),
  texts: Object.fromEntries(Object.entries(persisted.articles).map(([id, value]) => [id, value.normalizedText])), policies: REVIEWED_SECURITY_OBSERVATION_POLICY })

// Replay both pinned issue #45 pages through the live refresh continuity and coverage gates.
const vspcHeaderEvidence = JSON.parse(await readFile(new URL('./fixtures/catalog-repair/2026-11-28-vspc-product-header.json', import.meta.url), 'utf8'))
for (const { articleId, url, before, after, beforeHash, afterHash, acceptedPageState, acceptedRoute } of vspcHeaderEvidence.articles) {
  const baseline = createSecurityReviewBaseline(articleId, before)
  assert.equal(baseline.contentFingerprint, beforeHash)
  assert.equal(fingerprintSecurityArticleContent(after), afterHash)
  assert.equal(acceptedPageState.contentFingerprint, beforeHash)
  assert.equal(after.replace(' | 9.4 Published:', ' Published:'), before)
  const stateFor = (text) => ({
    articleId,
    ...extractSecurityArticleScope(text),
    contentFingerprint: fingerprintSecurityArticleContent(text),
    ...(acceptedRoute.classification === 'inventory' ? { observedCveIds: extractCveIds(text) } : {}),
  })
  assert.deepEqual(stateFor(before), acceptedPageState)
  const input = {
    baselines: { schemaVersion: 1, articles: { [articleId]: baseline } },
    previousStates: [acceptedPageState],
    policies: REVIEWED_SECURITY_OBSERVATION_POLICY,
  }
  const reconcile = (text, previous = input) => reconcileSecurityReviewBaselines({
    ...previous, states: [stateFor(text)], texts: { [articleId]: text },
  })
  const review = reconcile(after)
  assert.deepEqual(review.equivalentChanges, [articleId])
  assert.deepEqual(review.inventoryChanges, [])
  assert.deepEqual(assertSecurityFeedPageStateContinuity(review.continuityStates, [stateFor(after)], { allowInventoryExpansion: false }), [stateFor(after)])
  assert.equal(input.baselines.articles[articleId].normalizedText, before)
  assert.equal(input.previousStates[0].contentFingerprint, beforeHash)
  assert.equal(review.next.articles[articleId].normalizedText, after)
  assert.equal(review.next.articles[articleId].contentFingerprint, afterHash)
  const next = { ...input, baselines: review.next, previousStates: [stateFor(after)] }
  assert.deepEqual(reconcile(after, next).equivalentChanges, [])

  const article = { id: articleId, type: 'security', url, product: [{ title: 'Veeam Service Provider Console' }] }
  const parsedCoverage = catalog.securityFindings.filter(finding => finding.productId === 'vspc')
    .flatMap(finding => finding.sourceIds.filter(id => /^kb[0-9]+$/.test(id))
      .map(id => ({ articleId: id, productId: 'vspc', cveIds: finding.cves })))
  const cover = (text, review) => assertSecurityFeedCoverage({
    articles: [article],
    classifications: buildSecurityArticleClassifications([article], securityClassificationOverrides),
    articlePages: { [articleId]: REVIEWED_SECURITY_OBSERVATION_POLICY[articleId]
      ? { html: text, ...observeReviewedSecurityArticle(articleId, text, { equivalentFingerprint: review.acceptedFingerprints[articleId] }) }
      : text },
    parsedCoverage,
    catalog,
  })
  const coverage = cover(after, review)
  assert.deepEqual(coverage, cover(before, reconcile(before)))
  assert.deepEqual(assertSecurityFeedRouteContinuity([acceptedRoute], coverage.articles), [acceptedRoute])

  const rejected = [
    after.replace(' | 9.4 Published:', ' | 9.5 Published:'),
    after.replace(' | 9.4 Published:', ' | 9.4 | 9.4 Published:'),
    after.replace(' | 9.3 | 9.4 Published:', ' | 9.4 | 9.3 Published:'),
    after.replace('Product: Veeam Service Provider Console', 'Product: Veeam ONE'),
    after.replace(/Published: [0-9-]+/, 'Published: 2026-11-28'),
    after.replace(/Last Modified: [0-9-]+/, 'Last Modified: 2026-11-28'),
    after.replace(/CVE-[0-9-]+/g, 'CVE-2026-12345'),
    after + ' | 9.4 Published:',
    ...(articleId === 'kb4575' ? [
      after.replace('does not affect other Veeam products', 'also affects other Veeam products'),
      after.replace('7.0.0.19551', '7.0.0.19553'),
    ] : [
      after.replace('9.3.0.35057', '9.3.0.35058'),
      after.replace('axios upgraded to version 1.16.1', 'axios upgraded to version 1.16.2'),
      after.replace('Security Fixes and Improvements 9.3.0.35057', 'Security Fixes and Improvements 9.4.0.99999 CVE-2026-12345 vulnerability was fixed. 9.3.0.35057'),
    ]),
  ]
  for (const changed of rejected) {
    assert.notEqual(changed, after)
    const blocked = reconcile(changed)
    assert.deepEqual(blocked.equivalentChanges, [])
    assert.deepEqual(blocked.inventoryChanges, [])
    assert.throws(() => assertSecurityFeedPageStateContinuity(blocked.continuityStates, [stateFor(changed)], { allowInventoryExpansion: false }),
      error => error.report?.findings.some(finding => finding.code === 'REVIEWED_ARTICLE_CONTENT_CHANGED'))
  }
  const rollback = reconcile(before, next)
  assert.deepEqual(rollback.equivalentChanges, [])
  assert.throws(() => assertSecurityFeedPageStateContinuity(rollback.continuityStates, [stateFor(before)]), /Security feed coverage failed/)

  const unlisted = scenario('kb9999', before.replace(`KB ID: ${articleId.slice(2)}`, 'KB ID: 9999'), after.replace(`KB ID: ${articleId.slice(2)}`, 'KB ID: 9999'))
  assert.deepEqual(unlisted.review.equivalentChanges, [])
  assert.throws(() => assertSecurityFeedPageStateContinuity(unlisted.review.continuityStates, [unlisted.next]), /Security feed coverage failed/)
}

// KB4879 stays source-reviewed, but does not generate a product-build warning.
const updaterText = persisted.articles.kb4879.normalizedText
assert.deepEqual(observeReviewedSecurityArticle('kb4879', updaterText).observedCves, [])
assert.throws(() => observeReviewedSecurityArticle('kb4879', updaterText.replaceAll('12.3.0.65', '12.3.0.66')), /changed/)
const updaterCoverage = assertSecurityFeedCoverage({
  articles: [{ id: 'kb4879', type: 'security', url: '/kb4879', product: [{ title: 'Veeam Backup & Replication' }] }],
  classifications: REVIEWED_SECURITY_CLASSIFICATIONS,
  articlePages: { kb4879: updaterText },
  catalog,
})
assert.equal(updaterCoverage.articles[0].classification, 'informational')
assertSecurityFeedRouteContinuity(
  catalog.securityFeedRoutes.filter(({ articleId }) => articleId === 'kb4879'),
  updaterCoverage.articles.map(({ articleId, classification, productIds, multiProduct }) => ({ articleId, classification, productIds, multiProduct })),
)

// KB4976 dedicated advisory baseline
const nginxPersisted = persisted.articles.kb4976
assert.ok(nginxPersisted)
assert.equal(nginxPersisted.contentFingerprint, REVIEWED_SECURITY_OBSERVATION_POLICY.kb4976.contentFingerprint)
assert.equal(nginxPersisted.reviewedFingerprint, REVIEWED_SECURITY_OBSERVATION_POLICY.kb4976.contentFingerprint)
assert.equal(catalog.securityFeedPageStates.find(({ articleId }) => articleId === 'kb4976').contentFingerprint, nginxPersisted.contentFingerprint)
const nginxReconciled = createSecurityReviewBaseline('kb4976', nginxPersisted.normalizedText, nginxPersisted.reviewedFingerprint)
assert.equal(nginxReconciled.contentFingerprint, nginxPersisted.contentFingerprint)
assert.equal(nginxReconciled.comparisonFingerprint, nginxPersisted.comparisonFingerprint)
assert.equal(observeReviewedSecurityArticle('kb4976', nginxPersisted.normalizedText, { equivalentFingerprint: nginxPersisted.contentFingerprint }).observedCves.length, 5)
console.log('Security review baseline, equivalence, fail-closed, and report tests passed.')
