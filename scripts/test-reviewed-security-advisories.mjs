import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { buildSecurityArticleClassifications, classifySecurityFeedArticles, inspectSecurityFeedCoverage } from './lib/security-feed-coverage.mjs'
import {
  REVIEWED_SECURITY_ADVISORIES,
  REVIEWED_SECURITY_CLASSIFICATIONS,
  REVIEWED_SECURITY_OBSERVATION_POLICY,
  REVIEWED_SECURITY_PARSED_COVERAGE,
  ReviewedSecurityObservationError,
  extractReviewedSecurityCveIds,
  fingerprintReviewedSecurityMainArticle,
  mergeReviewedSecurityAdvisories,
  normalizeReviewedSecurityMainArticle,
  observeReviewedSecurityArticle,
} from './lib/reviewed-security-advisories.mjs'

const decemberSource = async articleId => (await readFile(new URL(`./fixtures/catalog-repair/2026-12-15-${articleId}.txt`, import.meta.url), 'utf8')).trimEnd()

const reviewBaselines = JSON.parse(await readFile(new URL('./data/security-review-baselines.json', import.meta.url), 'utf8'))

assert.deepEqual(extractReviewedSecurityCveIds('CVE20155742 and CVE-2024-40715'), ['CVE-2015-5742', 'CVE-2024-40715'])

for (const [articleId, policy] of Object.entries(REVIEWED_SECURITY_OBSERVATION_POLICY)) {
  if (policy.classification === 'informational') {
    assert.match(policy.contentFingerprint, /^sha256:[a-f0-9]{64}$/)
    continue
  }
  const captured = ['kb4966', 'kb4981'].includes(articleId) ? await decemberSource(articleId) : null
  const content = captured ?? (policy.contentFingerprint ? reviewBaselines.articles[articleId].normalizedText : policy.expectedCveIds.join(' '))
  const observation = observeReviewedSecurityArticle(articleId.toUpperCase(), content, {
    equivalentFingerprint: policy.contentFingerprint && !captured ? reviewBaselines.articles[articleId].contentFingerprint : undefined,
  })
  assert.deepEqual(observation.observedCves, policy.expectedCveIds, `${articleId} did not retain its reviewed page-CVE set`)
}

assert.throws(
  () => observeReviewedSecurityArticle('kb4771', 'CVE-2025-48983 CVE-2025-48984'),
  (error) => error instanceof ReviewedSecurityObservationError && error.missingCveIds.includes('CVE-2025-48982'),
)
assert.throws(
  () => observeReviewedSecurityArticle('kb4879', 'CVE-2099-9999'),
  (error) => error instanceof ReviewedSecurityObservationError && error.unexpectedCveIds.includes('CVE-2099-9999'),
)

assert.deepEqual(REVIEWED_SECURITY_CLASSIFICATIONS.kb4508.productIds, ['veeam-one', 'vro'])
assert.equal(REVIEWED_SECURITY_CLASSIFICATIONS.kb4508.multiProduct, true)
assert.equal(REVIEWED_SECURITY_CLASSIFICATIONS.kb4857.classification, 'informational')
assert.equal(REVIEWED_SECURITY_CLASSIFICATIONS.kb4857.allowNoCves, true)
assert.equal(REVIEWED_SECURITY_CLASSIFICATIONS.kb4236.classification, 'informational')
assert.deepEqual(REVIEWED_SECURITY_CLASSIFICATIONS.kb4236.productIds, ['vbr'])
assert.equal(REVIEWED_SECURITY_CLASSIFICATIONS.kb4236.informationalReason, 'UNTRACKED_MANAGED_COMPONENT')
for (const articleId of ['kb4917', 'kb4919', 'kb4920', 'kb4921', 'kb4922', 'kb4923', 'kb4924', 'kb4925']) {
  assert.equal(REVIEWED_SECURITY_CLASSIFICATIONS[articleId].classification, 'informational')
  assert.equal(REVIEWED_SECURITY_CLASSIFICATIONS[articleId].informationalReason, 'UNTRACKED_MANAGED_COMPONENT')
  assert.equal(REVIEWED_SECURITY_CLASSIFICATIONS[articleId].allowNoCves, true)
}
assert.equal(REVIEWED_SECURITY_CLASSIFICATIONS.kb4926.classification, 'out-of-scope')
assert.deepEqual(REVIEWED_SECURITY_CLASSIFICATIONS.kb4926.productIds, [])
assert.equal(REVIEWED_SECURITY_CLASSIFICATIONS.kb4712.informationalReason, 'UNTRACKED_MANAGED_COMPONENT')
assert.deepEqual(REVIEWED_SECURITY_CLASSIFICATIONS.kb4712.ignoredCveIds, ['CVE-2025-23114'])
assert.equal(REVIEWED_SECURITY_CLASSIFICATIONS.kb4709.informationalReason, 'UNTRACKED_MANAGED_COMPONENT')
assert.equal(REVIEWED_SECURITY_CLASSIFICATIONS.kb4879.classification, 'informational')
assert.equal(REVIEWED_SECURITY_CLASSIFICATIONS.kb4879.informationalReason, 'UNTRACKED_MANAGED_COMPONENT')

const kb4649 = REVIEWED_SECURITY_OBSERVATION_POLICY.kb4649
const kb4649Observation = observeReviewedSecurityArticle('kb4649', kb4649.expectedCveIds.join(' '))
assert.deepEqual(Object.keys(kb4649Observation.observedCvesByProduct), ['vbr', 'veeam-one', 'vspc'])
assert.equal(kb4649Observation.observedCvesByProduct.vbr.includes('CVE-2024-40709'), false)
assert.equal(kb4649Observation.observedCvesByProduct.vspc.length, 5)

const semanticOne = '<nav>first chrome</nav><h1>Reviewed article</h1><p>Stable issue text.</p><div>Thank you!</div><footer>first footer</footer>'
const semanticTwo = '<nav>changed chrome</nav><h1>Reviewed article</h1><p>Stable issue text.</p><h4>Related Articles</h4><p>Unrelated Veeam ONE article</p><div>Thank you!</div><footer>changed footer</footer>'
assert.equal(normalizeReviewedSecurityMainArticle(semanticOne), 'Reviewed article Stable issue text.')
assert.equal(fingerprintReviewedSecurityMainArticle(semanticOne), fingerprintReviewedSecurityMainArticle(semanticTwo))

const coverage = (articleId, productId) => REVIEWED_SECURITY_PARSED_COVERAGE
  .find((record) => record.articleId === articleId && record.productId === productId)?.cveIds ?? []
assert.deepEqual(coverage('kb4771', 'vbr'), ['CVE-2025-48983', 'CVE-2025-48984'])
assert.deepEqual(coverage('kb4743', 'vbr'), ['CVE-2025-23121', 'CVE-2025-24286'])
assert.deepEqual(coverage('kb4693', 'vbr').includes('CVE-2024-45207'), false)
assert.deepEqual(coverage('kb4902', 'vbr'), ['CVE-2026-58070', 'CVE-2026-58069'])
assert.deepEqual(coverage('kb4934', 'vbr'), ['CVE-2025-64393', 'CVE-2026-93026'])
assert.deepEqual(coverage('kb4934', 'enterprise-manager'), ['CVE-2025-64392'])
assert.deepEqual(coverage('kb4892', 'veeam-one'), ['CVE-2026-64633', 'CVE-2026-58075', 'CVE-2026-58074', 'CVE-2026-64631', 'CVE-2026-64632', 'CVE-2026-64634', 'CVE-2026-64630'])
assert.deepEqual(coverage('kb4905', 'veeam-one'), ['CVE-2026-65641'])
assert.deepEqual(coverage('kb4852', 'vbr'), ['CVE-2026-32997'])
assert.deepEqual(coverage('kb4581', 'enterprise-manager'), ['CVE-2024-29849', 'CVE-2024-29850', 'CVE-2024-29851', 'CVE-2024-29852'])
assert.deepEqual(coverage('kb4541', 'vro'), ['CVE-2024-22021', 'CVE-2024-22022'])
assert.deepEqual(coverage('kb4585', 'vro'), ['CVE-2024-29855'])
assert.deepEqual(coverage('kb4236', 'vbr'), [])
for (const articleId of ['kb4917', 'kb4919', 'kb4920', 'kb4921', 'kb4922', 'kb4923', 'kb4924', 'kb4925']) {
  assert.deepEqual(coverage(articleId, 'vbr'), [])
}
assert.deepEqual(coverage('kb4857', 'vro'), [])

const releaseProducts = new Map()
for (const advisory of REVIEWED_SECURITY_ADVISORIES) {
  for (const releaseId of [...(advisory.affectedReleaseIds ?? []), ...(advisory.fixedReleaseId ? [advisory.fixedReleaseId] : [])]) {
    releaseProducts.set(releaseId, advisory.productId)
  }
}
const base = {
  sources: [{ id: 'kb4581', title: 'stale', url: 'https://example.invalid', checkedAt: '2020-01-01T00:00:00.000Z' }],
  releases: [...releaseProducts].map(([id, productId]) => ({ id, productId, aliases: [] })),
  securityFindings: [
    { id: 'keep', productId: 'vbr', cves: ['CVE-2000-0001'], sourceIds: ['kb9999'] },
    { id: 'vbr-kb4879-updater-component-privilege-escalation', productId: 'vbr', cves: [], affectedVersionPrefixes: ['13.'], sourceIds: ['kb4879'] },
    { id: 'vbr-cve-2024-45207', productId: 'vbr', cves: ['CVE-2024-45207'], sourceIds: ['security-kb', 'kb4693'] },
    { id: 'vbr-cve-2026-32996', productId: 'vbr', cves: ['CVE-2026-32996'], sourceIds: ['security-kb', 'kb4852'] },
    { id: 'em-cve-2024-29849', productId: 'enterprise-manager', cves: ['CVE-2024-29849'], sourceIds: ['kb4581'], isCisaKev: false },
  ],
}

const merged = mergeReviewedSecurityAdvisories(base, { checkedAt: '2026-08-06T00:00:00.000Z' })
assert.equal(merged.catalog.securityFindings.some((finding) => finding.id === 'keep'), true)
assert.equal(merged.catalog.securityFindings.some((finding) => finding.id === 'vbr-cve-2024-45207'), false)
assert.equal(merged.catalog.securityFindings.some((finding) => finding.id === 'vbr-cve-2026-32996'), false)
assert.equal(merged.catalog.securityFindings.filter((finding) => finding.sourceIds.includes('kb4693')).length, 8)
assert.equal(merged.catalog.securityFindings.filter((finding) => finding.sourceIds.includes('kb4508') && finding.productId === 'vro').length, 4)
assert.equal(merged.catalog.securityFindings.filter((finding) => finding.sourceIds.includes('kb4581')).length, 4)
assert.equal(merged.catalog.securityFindings.filter((finding) => finding.sourceIds.includes('kb4541')).length, 2)
assert.equal(merged.catalog.securityFindings.filter((finding) => finding.sourceIds.includes('kb4585')).length, 1)

const kb4948Findings = merged.catalog.securityFindings.filter(finding => finding.sourceIds.includes('kb4948'))
assert.equal(kb4948Findings.length, 23)
assert.equal(new Set(kb4948Findings.map(finding => finding.id)).size, 23)
assert.deepEqual(kb4948Findings.filter(finding => finding.productId === 'enterprise-manager').map(finding => finding.cves[0]).sort(),
  ['CVE-2026-93020', 'CVE-2026-93028'])
for (const cve of ['CVE-2026-87906', 'CVE-2026-93021']) {
  const finding = kb4948Findings.find(item => item.cves.includes(cve))
  assert.equal(finding.productId, 'vbr')
  assert.deepEqual(finding.affectedBuildRanges, [{ versionPrefix: '12.', throughBuild: '12.3.2.4854' }])
  assert.match(finding.remediation, /12\.3\.2\.4934/)
}
assert.equal(kb4948Findings.some(finding => finding.cves.some(cve => ['CVE-2026-21670', 'CVE-2026-105477'].includes(cve))), false)

const kb4902Finding = merged.catalog.securityFindings.find((finding) => finding.id === 'vbr-cve-2026-58070')
assert.deepEqual(kb4902Finding.affectedBuildRanges, [{ versionPrefix: '13.', throughBuild: '13.0.2.29' }])
assert.equal(kb4902Finding.fixedReleaseId, 'vbr-build-13-1-0-411')
assert.equal(kb4902Finding.cvssScore, 6.8)
assert.match(kb4902Finding.remediation, /13\.0\.3\.63/)
assert.match(kb4902Finding.remediation, /After upgrading, change the passwords associated with credentials used for Application-Aware Processing/)
assert.match(kb4902Finding.remediation, /prevents future password logging but does not remove existing log files/)
const cloudConnectFinding = merged.catalog.securityFindings.find(finding => finding.id === 'vbr-cve-2026-58069')
assert.deepEqual(cloudConnectFinding.affectedBuildRanges, [{ versionPrefix: '12.', throughBuild: '12.3.2.4854' }, { versionPrefix: '13.', throughBuild: '13.0.2.29' }])
assert.equal(cloudConnectFinding.cvssScore, 8.3)
assert.match(cloudConnectFinding.remediation, /12\.3\.2\.4934/)
assert.doesNotMatch(cloudConnectFinding.remediation, /password/)
assert.ok(cloudConnectFinding.conditions.some(condition => /Cloud Connect/.test(condition)))
for (const [cve, productId, score] of [['CVE-2025-64393', 'vbr', 9.4], ['CVE-2026-93026', 'vbr', 6.1], ['CVE-2025-64392', 'enterprise-manager', 4.8]]) {
  const findings = merged.catalog.securityFindings.filter(finding => finding.cves.includes(cve))
  assert.equal(findings.length, 1)
  assert.equal(findings[0].productId, productId)
  assert.equal(findings[0].cvssScore, score)
  assert.deepEqual(findings[0].affectedBuildRanges, [{ versionPrefix: '12.', throughBuild: '12.3.2.4854' }])
}
assert.equal(merged.catalog.securityFindings.some(finding => finding.cves.some(cve => ['CVE-2026-58068', 'CVE-2025-64391'].includes(cve))), false)

const kb4892CredentialFinding = merged.catalog.securityFindings.find((finding) => finding.id === 'veeam-one-cve-2026-64632')
assert.deepEqual(kb4892CredentialFinding.affectedBuildRanges, [
  { versionPrefix: '12.', throughBuild: '12.3.0.4670' },
  { versionPrefix: '13.', throughBuild: '13.0.2.6723' },
])
assert.equal(kb4892CredentialFinding.cvssScore, 8.5)
assert.match(kb4892CredentialFinding.remediation, /12\.3\.0\.7165/)

const kb4905Finding = merged.catalog.securityFindings.find((finding) => finding.id === 'veeam-one-cve-2026-65641')
assert.deepEqual(kb4905Finding.affectedBuildRanges, [{ versionPrefix: '13.', throughBuild: '13.1.0.7034' }])
assert.equal(kb4905Finding.fixedReleaseId, 'veeam-one-build-13-1-0-7233')
assert.equal(kb4905Finding.cvssScore, 9.3)

for (const articleId of ['kb4491']) {
  const [finding] = merged.catalog.securityFindings.filter((item) => item.sourceIds.includes(articleId))
  assert.deepEqual(finding.cves, [], `${articleId} must retain a source-backed no-CVE finding`)
  assert.equal(merged.catalog.sources.some((source) => source.id === articleId), true)
}
assert.equal(merged.catalog.securityFindings.some((finding) => finding.sourceIds.includes('kb4879')), false, 'refresh must remove the obsolete product-build finding')
assert.equal(merged.catalog.sources.some((source) => source.id === 'kb4879'), true, 'retain the informational source for review')
assert.equal(merged.catalog.sources.find((source) => source.id === 'kb4581').url, 'https://www.veeam.com/kb4581')
assert.equal(merged.catalog.sources.some((source) => source.id === 'kb4857'), true)

const mergedAgain = mergeReviewedSecurityAdvisories(merged.catalog)
assert.equal(mergedAgain.catalog.securityFindings.length, merged.catalog.securityFindings.length, 'reviewed merge must be idempotent and article-scoped')
assert.equal(new Set(mergedAgain.catalog.securityFindings.map((finding) => finding.id)).size, mergedAgain.catalog.securityFindings.length)

const noImpactHtml = await readFile(new URL('./fixtures/security-notices/kb4953.html', import.meta.url), 'utf8')
const noImpactArticle = { id: 'kb4953', type: 'security', url: '/kb4953', product: [], seoTitle: 'PHP2Shell Vulnerability' }
assert.equal(REVIEWED_SECURITY_CLASSIFICATIONS.kb4953.classification, 'informational')
assert.equal(REVIEWED_SECURITY_CLASSIFICATIONS.kb4953.productIds.length, 6)
assert.deepEqual(observeReviewedSecurityArticle('kb4953', noImpactHtml).observedCvesByProduct,
  { vbr: [], 'enterprise-manager': [], 'veeam-one': [], vro: [], vspc: [], vb365: [] })
assert.ok(normalizeReviewedSecurityMainArticle(noImpactHtml).includes('Veeam products and Veeam SaaS solutions are not affected'))
assert.throws(() => observeReviewedSecurityArticle('kb4953', noImpactHtml.replace('are not affected', 'are affected')), ReviewedSecurityObservationError)
assert.throws(() => observeReviewedSecurityArticle('kb4953', noImpactHtml + ' CVE-2026-99999'), ReviewedSecurityObservationError)
assert.equal(merged.catalog.securityFindings.some(finding => finding.sourceIds.includes('kb4953')), false)
assert.equal(merged.catalog.securityNotices.find(notice => notice.id === 'kb4953').displayUntil, '2026-11-21')
const noImpactCoverage = inspectSecurityFeedCoverage({
  articles: [noImpactArticle], classifications: REVIEWED_SECURITY_CLASSIFICATIONS,
  articlePages: { kb4953: { content: normalizeReviewedSecurityMainArticle(noImpactHtml), observedCves: observeReviewedSecurityArticle('kb4953', noImpactHtml).observedCves } },
  catalog: { securityFindings: [] }, parsedCoverage: [],
})
assert.equal(noImpactCoverage.report.ok, true, JSON.stringify(noImpactCoverage))
const unknownCoverage = inspectSecurityFeedCoverage({ articles: [noImpactArticle], classifications: {}, articlePages: {}, catalog: { securityFindings: [] }, parsedCoverage: [] })
assert.ok(unknownCoverage.report.findings.some(finding => finding.code === 'UNCLASSIFIED_SECURITY_ARTICLE'))

const windowsPrerequisites = (await readFile(new URL('./fixtures/catalog-repair/2026-12-17-kb4989.txt', import.meta.url), 'utf8')).trimEnd()
const windowsCves = ['CVE-2026-105519', 'CVE-2026-142748', 'CVE-2026-145705']
assert.deepEqual(REVIEWED_SECURITY_CLASSIFICATIONS.kb4989.ignoredCveIds, windowsCves)
assert.deepEqual(observeReviewedSecurityArticle('kb4989', windowsPrerequisites), {
  observedCves: windowsCves,
  observedCvesByProduct: { vbr: [], 'enterprise-manager': [], 'veeam-one': [], vro: [], vspc: [], vb365: [] },
})
assert.equal(merged.catalog.securityFindings.some(finding => finding.sourceIds.includes('kb4989')), false)
assert.match(windowsPrerequisites, /apply Microsoft security updates to all Windows servers/)
assert.match(windowsPrerequisites, /Windows servers with IIS enabled should be updated and verified first/)
assert.match(windowsPrerequisites, /Veeam Software Appliance \(Linux-based Veeam Backup & Replication\).*is not affected.*Windows servers in the same deployment, such as backup proxies, remain in scope/)
for (const [before, after] of [
  ['apply Microsoft security updates', 'apply Veeam patches'],
  ['is not affected by these vulnerabilities', 'is affected by these vulnerabilities'],
  ['remain in scope', 'are excluded'],
  ['CVE-2026-145705', 'CVE-2026-99999'],
]) {
  assert.throws(() => observeReviewedSecurityArticle('kb4989', windowsPrerequisites.replaceAll(before, after)), ReviewedSecurityObservationError)
}

console.log('Reviewed cross-product security advisory fixture test passed.')

const kernelArticle = {
  id: 'kb4966', type: 'security', url: '/kb4966', seoTitle: 'CVE-2026-98432 Impact Statement',
  product: ['Veeam Backup & Replication', 'Veeam Software Appliance', 'Veeam Agent for Linux',
    'Veeam Plug-In for AWS', 'Veeam Plug-In for Microsoft Azure', 'Veeam Plug-In for Google Cloud',
    'Veeam Cloud Connect', 'Veeam Kasten for Kubernetes'].map(title => ({ title })),
}
const kernelClassification = classifySecurityFeedArticles({
  articles: [kernelArticle],
  classifications: buildSecurityArticleClassifications([kernelArticle], REVIEWED_SECURITY_CLASSIFICATIONS),
})[0]
assert.equal(kernelClassification.classification, 'dedicated')
assert.deepEqual(kernelClassification.productIds, ['vbr', 'vro'])
assert.equal(kernelClassification.multiProduct, true)
const kernelText = await decemberSource('kb4966')
assert.equal(fingerprintReviewedSecurityMainArticle(kernelText), REVIEWED_SECURITY_OBSERVATION_POLICY.kb4966.contentFingerprint)
const kernelObservation = observeReviewedSecurityArticle('kb4966', kernelText)
assert.throws(() => observeReviewedSecurityArticle('kb4966', kernelText.replaceAll('12.3.2.5029', '12.3.2.9999')), ReviewedSecurityObservationError, 'Changed patch prerequisites require review even when CVEs are unchanged')
assert.throws(() => observeReviewedSecurityArticle('kb4966', kernelText + ' The private fix is no longer available.'), ReviewedSecurityObservationError)
assert.throws(() => observeReviewedSecurityArticle('kb4966', kernelText + ' CVE-2099-12345'), ReviewedSecurityObservationError)
assert.throws(() => observeReviewedSecurityArticle('kb4966', kernelText.replaceAll('CVE-2026-98432', '')), ReviewedSecurityObservationError)
assert.deepEqual(kernelObservation.observedCvesByProduct, { vbr: ['CVE-2026-98432'], vro: ['CVE-2026-98432'] })
assert.throws(() => observeReviewedSecurityArticle('kb4966', 'CVE-2026-98432 CVE-2099-12345'), ReviewedSecurityObservationError)
assert.throws(() => observeReviewedSecurityArticle('kb4966', ''), ReviewedSecurityObservationError)
const kernelCoverage = inspectSecurityFeedCoverage({
  articles: [kernelArticle], classifications: REVIEWED_SECURITY_CLASSIFICATIONS,
  articlePages: { kb4966: { ...kernelObservation, observedProductIds: ['vbr', 'vro'], observedOutOfScopeProduct: true } },
  catalog: merged.catalog, parsedCoverage: REVIEWED_SECURITY_PARSED_COVERAGE,
})
assert.equal(kernelCoverage.report.ok, true, JSON.stringify(kernelCoverage.report))
const kernelFindings = merged.catalog.securityFindings.filter(finding => finding.cves.includes('CVE-2026-98432'))
assert.deepEqual(kernelFindings.map(finding => [finding.productId, finding.affectedVersionPrefixes, finding.fixedReleaseId]), [
  ['vbr', ['13.0.3.', '13.1.'], 'vbr-build-13-2-0-193'],
  ['vro', ['13.1.'], undefined],
])

const nginxArticle = {
  id: 'kb4976', type: 'security', url: '/kb4976', seoTitle: 'NGINX2ROOT Impact Statement',
  product: [
    'Veeam Backup & Replication', 'Veeam Software Appliance',
    'Veeam Data Cloud for AWS', 'Veeam Data Cloud for Salesforce',
    'Veeam Data Cloud for Microsoft Azure', 'Veeam Backup for Salesforce',
    'Veeam Plug-In for AWS', 'Veeam Plug-In for Microsoft Azure',
    'Veeam Plug-In for Google Cloud',
  ].map((title) => ({ title })),
}
const nginxClassification = classifySecurityFeedArticles({
  articles: [nginxArticle],
  classifications: buildSecurityArticleClassifications([nginxArticle], REVIEWED_SECURITY_CLASSIFICATIONS),
})[0]
assert.equal(nginxClassification.classification, 'dedicated')
assert.deepEqual(nginxClassification.productIds, ['vbr'])
assert.equal(nginxClassification.multiProduct, true)
const nginxText = reviewBaselines.articles.kb4976.normalizedText
assert.equal(reviewBaselines.articles.kb4976.reviewedFingerprint, REVIEWED_SECURITY_OBSERVATION_POLICY.kb4976.contentFingerprint)
assert.equal(fingerprintReviewedSecurityMainArticle(nginxText), reviewBaselines.articles.kb4976.contentFingerprint)
const nginxOptions = { equivalentFingerprint: reviewBaselines.articles.kb4976.contentFingerprint }
const nginxObservation = observeReviewedSecurityArticle('kb4976', nginxText, nginxOptions)
assert.throws(() => observeReviewedSecurityArticle('kb4976', nginxText + ' CVE-2099-12345', nginxOptions), ReviewedSecurityObservationError)
assert.throws(() => observeReviewedSecurityArticle('kb4976', nginxText.replace('CVE-2026-123007', 'CVE-2026-999999'), nginxOptions), ReviewedSecurityObservationError)
assert.throws(() => observeReviewedSecurityArticle('kb4976', nginxText.replaceAll('CVE-2026-113425', ''), nginxOptions), ReviewedSecurityObservationError)
for (const [reviewed, changed] of [
  ['nginx-1.20.1-22.8.el9_6_ciq.3', 'nginx-1.20.1-22.8.el9_6_ciq.4'],
  ['Until the update is installed, restrict access', 'After the update is installed, restrict access'],
  ['The remaining vulnerabilities do not apply to the appliance configuration.', 'The remaining vulnerabilities also apply to the appliance configuration.'],
]) {
  assert.ok(nginxText.includes(reviewed))
  assert.throws(() => observeReviewedSecurityArticle('kb4976', nginxText.replace(reviewed, changed), nginxOptions),
    (error) => error instanceof ReviewedSecurityObservationError && !error.missingCveIds.length && !error.unexpectedCveIds.length)
}
assert.deepEqual(nginxObservation.observedCves.slice().sort(), [
  'CVE-2026-113425',
  'CVE-2026-121810',
  'CVE-2026-123007',
  'CVE-2026-123633',
  'CVE-2026-123634',
])
const nginxApplianceCves = ['CVE-2026-123007', 'CVE-2026-123633']
assert.deepEqual(nginxObservation.observedCvesByProduct, { vbr: nginxApplianceCves })
const nginxHtmlFixture = await readFile(new URL('./fixtures/security-notices/kb4976.html', import.meta.url), 'utf8')
assert.deepEqual(observeReviewedSecurityArticle('kb4976', nginxHtmlFixture), nginxObservation)

const nginxFindings = merged.catalog.securityFindings.filter((finding) => finding.sourceIds.includes('kb4976'))
assert.deepEqual(nginxFindings.map((finding) => finding.cves).sort(), nginxApplianceCves.map((cve) => [cve]))
for (const finding of nginxFindings) {
  assert.equal(finding.productId, 'vbr')
  assert.equal(finding.title, 'nginx memory corruption vulnerability (nginx2root) in Veeam appliances.')
  assert.equal(finding.cvssScore, undefined)
  assert.equal(finding.fixedReleaseId, undefined)
  assert.deepEqual(finding.affectedReleaseIds, [])
  assert.equal(finding.affectedBuildRanges, undefined)
  assert.deepEqual(finding.affectedVersionPrefixes, ['13.1.'])
  assert.match(finding.remediation, /Veeam Software Appliance 13\.1 and Veeam Infrastructure Appliance 13\.1/)
  assert.match(finding.remediation, /Veeam Updater.*nginx-1\.20\.1-22\.8\.el9_6_ciq\.3/)
  assert.match(finding.remediation, /Until the update is installed, restrict access to TCP port 443 on the appliances to trusted networks/)
  assert.ok(finding.conditions.some((c) => /Applies only to Veeam Software Appliance 13\.1/.test(c)))
  assert.ok(finding.conditions.some((c) => /HTTP\/2 cannot be disabled/.test(c)))
}

const vroPolicy = REVIEWED_SECURITY_OBSERVATION_POLICY.kb4981
const vroText = await decemberSource('kb4981')
assert.equal(vroPolicy.classification, 'dedicated')
assert.deepEqual(vroPolicy.productIds, ['vro'])
assert.deepEqual(observeReviewedSecurityArticle('kb4981', vroText).observedCves, ['CVE-2026-105478'])
assert.throws(() => observeReviewedSecurityArticle('kb4981', vroText.replace('13.1.0.483', '13.1.2.25')), ReviewedSecurityObservationError)
const vroFinding = merged.catalog.securityFindings.find(finding => finding.sourceIds.includes('kb4981'))
assert.equal(vroFinding.productId, 'vro')
assert.deepEqual(vroFinding.affectedBuildRanges, [{ versionPrefix: '13.', throughBuild: '13.1.0.483' }])
assert.equal(vroFinding.fixedReleaseId, 'vro-build-13-1-2-25')
