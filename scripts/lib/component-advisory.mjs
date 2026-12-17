import { createHash } from 'node:crypto'
import { normalizeComponentRedeployment } from './component-redeployment.mjs'

const hash = text => 'sha256:' + createHash('sha256').update(text).digest('hex')
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b)
const sorted = values => [...values].sort()
const ENVELOPE_HASH = 'sha256:a63673c278d583338f6cc6f1be039d5353d9768067bb04c17372bfa12200d3b4'
const FIX_CHECK = 'To check the version, open the Main Menu (≡) in the Veeam Backup & Replication Console and select Help > About.'
const ISO = 'New installations use the repacked Veeam Backup & Replication 13.1.2 ISO, which includes the fix. Installation files are downloaded from My Account .'
const VRO_ROW = 'Veeam Recovery Orchestrator 13.1 (embedded Veeam Backup & Replication helper appliances) Yes, until the private fix is installed Install the private fix '
const MEDIA_OLD = 'Veeam Recovery Media for Veeam Agent for Linux For Veeam Agent for Linux 13.1, the updated recovery media is delivered through Veeam Updater and available for download from this Veeam webpage . For the Veeam Agent for Linux version included with Veeam Backup & Replication 12.3, the updated recovery media is '
const MEDIA_NEW = 'Veeam Recovery Media for Veeam Agent for Linux Updated recovery media for Veeam Agent for Linux is available in the Additional Downloads section of the Veeam Recovery Media Download page.'
const SOURCE_TITLE = 'Linux kernel TCP/IPv4 use-after-free vulnerability in Veeam Linux components.'
const WORKER_ROW = 'Workers deployed by Veeam Plug-Ins for hypervisors Yes, until the kernel is updated Install the update through Veeam Updater '
const WORKER_ROW_CLARIFIED = 'Workers deployed by Veeam Plug-Ins for hypervisors Yes, until the worker is next launched Workers automatically update on launch. '
const WORKER_DESCRIPTION = 'Workers Deployed by Veeam Plug-Ins for Hypervisors For Veeam Plug-Ins for hypervisors included with Veeam Backup & Replication 13.1, workers receive the updated kernel the next time they are launched.'
const WORKER_DESCRIPTION_CLARIFIED = 'Workers Deployed by Veeam Plug-Ins for Hypervisors Workers deployed by Veeam Plug-Ins for hypervisors receive the updated kernel the next time they are launched.'
const PLATFORM_RELEASE = 'Veeam Data Platform 13.2, released on December 1, 2026,'
const KB4966_UPDATE = 'Update 2026-12-04: ' + PLATFORM_RELEASE + ' includes the fix for CVE-2026-98432.'
const KB4966_RELEASE_GUIDANCE = PLATFORM_RELEASE + ' includes Veeam Backup & Replication 13.2, Veeam Software Appliance 13.2, Veeam Infrastructure Appliance 13.2, and Veeam Agent for Linux 13.2. These releases include the fixes described in this article and are not affected by CVE-2026-98432. While CVE-2026-98432 also impacts Veeam Backup & Replication 13.0.3, no security patch will be made available for 13.0.3.'

const P5_UPDATE = 'Update 2026-12-15: Veeam Backup & Replication 12.3.2 P5 (build 12.3.2.5029 ), released on December 15, 2026, includes the fix for CVE-2026-98432.'
const P5_SUMMARY = 'Veeam Backup & Replication 12.3.2 P5 (build 12.3.2.5029), released on 2026-12-15, includes the Linux kernel fix for CVE-2026-98432 in the Veeam Linux appliance (used for Other OS FLR, SureBackup, and Cloud Replica) and in the Veeam Agent for Linux Recovery Media ISO.'
const P5_PROCEDURE = 'Veeam Backup & Replication 12.3 Veeam Backup & Replication 12.3.2 P5 (build 12.3.2.5029 ) includes the fix. For the patch and installation details, see Release Information for Veeam Backup & Replication 12.3 and Updates . Helper appliances that remain deployed must be redeployed after the update, as described in Linux-Based Helper Appliances .'
const P5_DELIVERY = 'The updated appliance is delivered through Veeam Updater on Veeam Software Appliance, through the private fix on Windows-based Veeam Backup & Replication 13.1, and through the 12.3.2 P5 patch on Veeam Backup & Replication 12.3.'
export const KB4966_VBR_P5 = Object.freeze({
  fixedBuild: '12.3.2.5029',
  fixedReleaseId: 'vbr-build-12-3-2-5029',
})
export const KB4966_VBR_P5_RANGE = Object.freeze({ versionPrefix: '12.3.', throughBuild: '12.3.2.5028' })

// KB4966 names the product versions. KB2680 and KB4738 identify the VBR build.
export const KB4966_VBR_RELEASE_GUIDANCE = Object.freeze({
  unpatchedVersion: '13.0.3',
  fixedVersion: '13.2',
  fixedBuild: '13.2.0.193',
  fixedReleaseId: 'vbr-build-13-2-0-193',
})

export function hasComponentReleaseEvidence(model, catalog) {
  if (!model?.vbrReleaseGuidance) return true
  const { fixedVersion, fixedBuild, fixedReleaseId } = model.vbrReleaseGuidance
  const platformFix = catalog.releases?.some(release => release.id === fixedReleaseId && release.productId === 'vbr'
    && [fixedVersion, fixedBuild].every(alias => release.aliases?.includes(alias))
    && ['kb2680', 'kb4738'].every(sourceId => release.sourceIds?.includes(sourceId))) === true
  const p5 = model.vbrP5
  return platformFix && (!p5 || catalog.releases?.some(release => release.id === p5.fixedReleaseId && release.productId === 'vbr'
    && release.aliases?.includes(p5.fixedBuild) && ['kb2680', 'kb4696'].every(sourceId => release.sourceIds?.includes(sourceId))))
}

export function componentVersionPrefixes(productId, model) {
  if (productId === 'vro') return ['13.1.']
  const unpatchedVersion = model.vbrReleaseGuidance?.unpatchedVersion
  return [...(model.vbrP5 ? [] : ['12.3.']), ...(unpatchedVersion ? [unpatchedVersion + '.'] : []), '13.1.']
}

function once(text, expression) {
  const matches = [...text.matchAll(new RegExp(expression.source, expression.flags.replace('g', '') + 'g'))]
  return matches.length === 1 ? matches[0] : null
}

// Recognized facts are removed from the article only after their relationships
// have been checked. The remaining envelope must match maintained vendor prose.
// Unknown paragraphs, negations, exclusions and additional products fail closed.
export function inspectComponentEnvelope(articleId, input) {
  if (typeof input !== 'string' || input.length > 100_000) return null
  const sourceText = input.replace(/\s+/g, ' ').trim()
  const p5 = articleId === 'kb4966' && sourceText.includes(KB4966_UPDATE + ' ' + P5_UPDATE + ' Summary ')
  const redeployment = normalizeComponentRedeployment(sourceText, { p5 })
  if (!redeployment) return null
  let text = redeployment.text
  const title = text.match(/^(CVE-\d{4}-\d{4,}) Impact Statement KB ID: (\d+) Product: /)
  if (!title || articleId !== 'kb' + title[2]) return null
  const cve = title[1]
  if (!same([...new Set(text.match(/CVE-\d{4}-\d{4,}/g))], [cve])) return null
  const score = once(text, /\(CVSS (\d+(?:\.\d+)?)\)/)
  if (!score || +score[1] <= 0 || +score[1] > 10) return null
  const kernel = once(text, /\(kernel ([\w.+-]+) \)/)
  if (!kernel) return null
  const quotes = [score[0], kernel[0], ...redeployment.quotes]
  if (p5) {
    const replacements = [
      [P5_UPDATE + ' ', ''],
      [P5_SUMMARY + ' While CVE-', 'While CVE-'],
      [P5_PROCEDURE + ' Linux-Based Helper Appliances', 'Linux-Based Helper Appliances'],
      [P5_DELIVERY, 'The updated appliance is delivered through Veeam Updater on Veeam Software Appliance and through the private fix on Windows-based Veeam Backup & Replication.'],
      ['through Veeam Updater, a private fix, or a patch.', 'through Veeam Updater or a private fix.'],
    ]
    for (const [before, after] of replacements) {
      if (text.split(before).length !== 2) return null
      text = text.replace(before, after)
    }
    quotes.push(P5_UPDATE, P5_SUMMARY, P5_PROCEDURE, P5_DELIVERY)
  }
  let vbrReleaseGuidance
  if (articleId === 'kb4966' && cve === 'CVE-2026-98432'
    && text.includes(KB4966_UPDATE + ' Summary ') && text.includes(' ' + KB4966_RELEASE_GUIDANCE + ' Veeam components')) {
    quotes.push(KB4966_UPDATE, KB4966_RELEASE_GUIDANCE)
    text = text.replace(KB4966_UPDATE + ' ', '').replace(KB4966_RELEASE_GUIDANCE + ' ', '')
    vbrReleaseGuidance = { ...KB4966_VBR_RELEASE_GUIDANCE }
  }
  const workerUpdates = text.includes(WORKER_ROW_CLARIFIED) ? 'automatic-on-launch' : 'legacy-summary'
  const workerRow = workerUpdates === 'automatic-on-launch' ? WORKER_ROW_CLARIFIED : WORKER_ROW
  const workerDescription = workerUpdates === 'automatic-on-launch' ? WORKER_DESCRIPTION_CLARIFIED : WORKER_DESCRIPTION
  if (!text.includes(workerRow) || !text.includes(workerDescription)) return null
  quotes.push(workerRow.trim(), workerDescription)
  text = text.replace(workerRow, WORKER_ROW).replace(workerDescription, WORKER_DESCRIPTION)
  const privateFixes = []
  for (const family of (p5 ? ['13.1'] : ['13.1', '12.3'])) {
    const start = text.indexOf('Private Fixes Veeam Backup & Replication 13.1')
    if (start < 0) return null
    const segment = text.slice(start)
    const prefix = 'Veeam Backup & Replication ' + family + ' '
    const ending = family === '13.1' && !p5 ? 'Veeam Backup & Replication 12.3 ' : 'More Information '
    const begin = segment.indexOf(prefix), end = segment.indexOf(ending, begin + prefix.length)
    if (begin < 0 || end < 0) return null
    const block = segment.slice(begin, end).trim()
    if (family === '12.3' && block === prefix + 'The private fix will be made available soon.') {
      privateFixes.push({ family, status: 'pending' })
    } else {
      const pattern = /^Veeam Backup & Replication (13\.1|12\.3) Before installing the private fix, ensure that (?:Windows-based )?Veeam Backup & Replication (\d+\.\d+\.\d+\.\d+) is installed\. (.+) Download (\d+\.\d+\.\d+) Private Fix Filename: (VeeamBackup&Replication_(\d+\.\d+\.\d+\.\d+)_(\d{8})_PrivateFix\.exe) SHA256: ([A-F0-9]{64})$/
      const m = block.match(pattern)
      if (!m || m[1] !== family || !m[2].startsWith(family + '.') || m[2] !== m[6] || m[4] !== m[2].split('.').slice(0, 3).join('.')
        || m[3] !== FIX_CHECK + (family === '13.1' ? ' ' + ISO : '')) return null
      privateFixes.push({ family, status: 'available', prerequisiteBuild: m[2], filename: m[5], sha256: m[8] })
    }
    quotes.push(block)
    text = text.replace(block, 'Veeam Backup & Replication ' + family + ' [private-fix facts]')
  }
  const row = once(text, /Veeam Backup & Replication 12\.3 \(Linux-based helper appliances\) Yes, until the private fix is installed (Install the private fix|Private fix will be made available soon)/)
  if (!row || (p5 || privateFixes[1].status === 'available') !== (row[1] === 'Install the private fix')) return null
  if (p5) text = text.replace(' More Information ', ' Veeam Backup & Replication 12.3 [private-fix facts] More Information ')
  text = text.replace(row[0], 'Veeam Backup & Replication 12.3 [private-fix row]')
  let orchestrator = null
  const vro = once(text, /Veeam Recovery Orchestrator 13\.1 Veeam Recovery Orchestrator (13\.1\.\d+\.\d+) includes Veeam Backup & Replication (13\.1\.\d+\.\d+) as an embedded component\. New installations use the repacked Veeam Data Platform Premium 13\.1 ISO, which includes the fix\. Installation files are downloaded from My Account \. On existing Veeam Recovery Orchestrator (13\.1\.\d+\.\d+) servers, the Veeam Backup & Replication 13\.1\.2 private fix must be installed\./)
  if (vro) {
    if (vro[1] !== vro[3] || vro[2] !== privateFixes[0].prerequisiteBuild || !text.includes(VRO_ROW)) return null
    orchestrator = { version: vro[1], embeddedBuild: vro[2] }
    quotes.push(VRO_ROW.trim(), vro[0])
    text = text.replace(VRO_ROW, '').replace(vro[0] + ' ', '')
  } else if (text.includes('Veeam Recovery Orchestrator')) return null
  const media = once(text, /Veeam Recovery Media for Veeam Agent for Linux 13\.1 Yes, for media created before the update (Install the update through Veeam Updater or download from this Veeam webpage \.|Download from this Veeam webpage \.) Veeam Recovery Media for (the Veeam Agent for Linux version included with Veeam Backup & Replication 12\.3|Veeam Agent for Linux 6\.3) Yes, for media created before the update (Private fix will be made available soon|Install the private fix or download from this Veeam webpage \.|Download from this Veeam webpage \.)/)
  if (!media) return null
  let recoveryMedia
  if (media[2] === 'Veeam Agent for Linux 6.3') {
    if (media[1] !== 'Download from this Veeam webpage .' || media[3] !== 'Download from this Veeam webpage .' || !text.includes(MEDIA_NEW)) return null
    recoveryMedia = 'additional-downloads'
    text = text.replace(MEDIA_NEW, '[recovery-media instructions]')
    quotes.push(MEDIA_NEW)
  } else {
    if (p5) return null
    recoveryMedia = privateFixes[1].status === 'pending' ? 'pending-legacy' : 'download-legacy'
    const body = MEDIA_OLD + (recoveryMedia === 'pending-legacy' ? 'delivered through the private fix .' : 'available for download from this Veeam webpage .')
    if (media[1] !== 'Install the update through Veeam Updater or download from this Veeam webpage .' ||
      (media[3] === 'Private fix will be made available soon') !== (recoveryMedia === 'pending-legacy') || !text.includes(body)) return null
    text = text.replace(body, '[recovery-media instructions]')
    quotes.push(body)
  }
  quotes.push(media[0])
  text = text.replace(media[0], '[recovery-media rows]')
  text = text.replaceAll(cve, '[CVE]').replace('KB ID: ' + title[2], 'KB ID: [article]')
    .replace(/Published: \d{4}-\d{2}-\d{2} Last Modified: \d{4}-\d{2}-\d{2}/, 'Published: [date] Last Modified: [date]')
    .replace(score[0], '(CVSS [score])').replace(kernel[0], '(kernel [version])')
  const model = { schemaVersion: 1, kind: 'linux-kernel-helper-appliances', cve, cvssScore: +score[1], kernel: kernel[1],
    productIds: orchestrator ? ['vbr', 'vro'] : ['vbr'], privateFixes, recoveryMedia, workerUpdates, orchestrator,
    ...(redeployment.model ? { redeployment: redeployment.model } : {}),
    ...(vbrReleaseGuidance ? { vbrReleaseGuidance } : {}),
    ...(p5 ? { vbrP5: { ...KB4966_VBR_P5 } } : {}) }
  if (model.redeployment && (model.redeployment.applianceVersion !== privateFixes[0].prerequisiteBuild || !orchestrator || recoveryMedia !== 'additional-downloads')) return null
  if ((p5 && !vbrReleaseGuidance) || (vbrReleaseGuidance && !model.redeployment)) return null
  return { model, quotes: quotes.filter(quote => sourceText.includes(quote)), envelopeHash: hash(text) }
}

export function parseComponentAdvisory(articleId, text) {
  const result = inspectComponentEnvelope(articleId, text)
  return result?.envelopeHash === ENVELOPE_HASH ? result : null
}

export function supportedComponentTransition(before, after) {
  if (!after) return false
  // Replacing a private fix with a public patch and changing applicability
  // requires a maintained review and coordinated baseline update.
  if (!before) return !after.vbrP5
  if (!same(before.vbrP5, after.vbrP5)) return false
  if (before.vbrReleaseGuidance && !same(before.vbrReleaseGuidance, after.vbrReleaseGuidance)) return false
  if (after.vbrReleaseGuidance && !before.vbrReleaseGuidance) {
    const { vbrReleaseGuidance, ...priorGuidance } = after
    return same(before, priorGuidance)
  }
  if (before.cve !== after.cve || before.cvssScore !== after.cvssScore || before.kernel !== after.kernel
    || (before.workerUpdates === 'automatic-on-launch' && after.workerUpdates !== 'automatic-on-launch')
    || (before.redeployment && !same(before.redeployment, after.redeployment))
    || before.productIds.some(id => !after.productIds.includes(id))
    || (before.orchestrator && !same(before.orchestrator, after.orchestrator))) return false
  for (const old of before.privateFixes) {
    const next = after.privateFixes.find(fix => fix.family === old.family)
    // Available patch identities cannot be silently replaced or withdrawn.
    if (!next || (old.status === 'available' && !same(old, next))) return false
  }
  return ['pending-legacy', 'download-legacy', 'additional-downloads'].indexOf(after.recoveryMedia) >=
    ['pending-legacy', 'download-legacy', 'additional-downloads'].indexOf(before.recoveryMedia)
}

export function componentAdvisories(articleId, model, existing = []) {
  const private12 = model.privateFixes.find(fix => fix.family === '12.3')
  const patch12 = model.vbrP5
    ? 'For VBR 12.3, install 12.3.2 P5 (build ' + model.vbrP5.fixedBuild + ') for the patched Linux helper appliance and Veeam Agent for Linux Recovery Media ISO. After patching, redeploy persistent helpers (including virtual labs and Azure helper appliances) and replace recovery media created before the update.'
    : private12.status === 'pending' ? 'The VBR 12.3 private fix is pending. Redeploy persistent helper appliances.'
      : 'For VBR 12.3, install ' + private12.prerequisiteBuild + ' and the ' + articleId.toUpperCase() + ' private fix. Redeploy persistent helper appliances.'
  const private13 = model.privateFixes.find(fix => fix.family === '13.1')
  const media = model.recoveryMedia === 'additional-downloads'
    ? 'Download updated recovery media for Veeam Agent for Linux 13.1 or 6.3 from Additional Downloads on the Veeam Recovery Media Download page and replace old media.'
    : 'Replace old recovery media using the delivery instructions in the advisory.'
  const azureHelpers = model.vbrP5
    ? ' For Azure helper appliances recorded as 13.1.2.57, the vendor-documented database procedure is an alternative to removing and re-adding those appliances.'
    : ' For Azure helper appliances, the vendor-documented database procedure is an alternative to removing and re-adding appliances.'
  const redeployment = model.redeployment ? azureHelpers + ' For Cloud Connect deployments where the private fix was installed on VBR 13.1.2.57, also upgrade or redeploy provider and tenant network extension appliances as directed in ' + articleId.toUpperCase() + '. Deployments updated using the repacked ISO with the integrated fix require no further network-extension action.' : ''
  return model.productIds.map(productId => {
    const old = existing.find(record => record.productId === productId)
    const releaseGuidance = productId === 'vbr' ? model.vbrReleaseGuidance : undefined
    const remediation = productId === 'vbr'
      ? 'For Software/Infrastructure Appliance 13.1, install the kernel update through Veeam Updater. For Windows VBR 13.1, install ' + private13.prerequisiteBuild + ' and the ' + articleId.toUpperCase() + ' private fix, or use the repacked installation ISO for a new installation. ' +
        (model.vbrP5 ? 'After updating or applying the private fix on 13.1, redeploy persistent helper appliances. ' : '') + patch12 + ' ' + (model.workerUpdates === 'automatic-on-launch' ? 'Hypervisor workers automatically update when next launched. ' : '') + media
      : 'On existing Veeam Recovery Orchestrator ' + model.orchestrator.version + ' servers, install the VBR 13.1.2 private fix for the embedded VBR ' + model.orchestrator.embeddedBuild + ' component, as directed in ' + articleId.toUpperCase() + '. New installations use the repacked Veeam Data Platform Premium 13.1 ISO. Redeploy persistent helper appliances as directed in the advisory.'
    return {
      ...(old ?? { articleId, productId, source: { id: articleId, title: 'Veeam ' + articleId.toUpperCase() + ': ' + model.cve + ' Impact Statement', url: 'https://www.veeam.com/' + articleId },
        affectedVersionPrefixes: componentVersionPrefixes(productId, model),
        conditions: ['Applies to the Linux helper appliances documented in the advisory. The product build alone does not establish remediation; component patches require separate verification.'],
        records: [{ cve: model.cve, title: SOURCE_TITLE, cvssScore: model.cvssScore }] }),
      ...(releaseGuidance ? {
        affectedVersionPrefixes: componentVersionPrefixes(productId, model),
        fixedReleaseId: releaseGuidance.fixedReleaseId,
        ...(model.vbrP5 ? { affectedBuildRanges: [{ ...KB4966_VBR_P5_RANGE }] } : {}),
        conditions: old?.conditions?.map(condition => condition === 'The VBR build number alone cannot establish remediation. Appliance kernels and Windows private fixes require separate verification.'
          ? 'For older affected releases, verify appliance kernels and Windows private fixes separately from the VBR build.'
          : condition) ?? ['Applies to the Linux helper appliances documented in the advisory. Verify component patch levels on older affected releases.'],
      } : {}),
      remediation: (releaseGuidance
        ? 'VBR ' + releaseGuidance.unpatchedVersion + ' is affected and Veeam will not provide a security patch for it. Upgrade to VBR ' + releaseGuidance.fixedVersion + ' (build ' + releaseGuidance.fixedBuild + '). Veeam Data Platform 13.2 also includes the fixes for Veeam Software Appliance, Veeam Infrastructure Appliance, and Veeam Agent for Linux 13.2. '
        : '') + remediation + (productId === 'vbr' ? redeployment : ''),
    }
  })
}

export function inspectComponentChange(article, reviewedData) {
  const after = parseComponentAdvisory(article.articleId, article.after)
  const before = article.before === null ? null : parseComponentAdvisory(article.articleId, article.before)
  if (!after || (article.before !== null && !before) || !supportedComponentTransition(before?.model, after.model)) return null
  const existing = reviewedData.advisories.filter(item => item.articleId === article.articleId)
  if (article.before === null && (existing.length || reviewedData.observationSpecs[article.articleId])) return null
  if (after.model.vbrReleaseGuidance) {
    const spec = reviewedData.observationSpecs[article.articleId]
    if (!before || existing.length !== before.model.productIds.length || spec?.classification !== 'dedicated' || spec.multiProduct !== true
      || spec.contentFingerprint !== hash(article.before) || !same(spec.componentAdvisory, before.model)
      || !same(spec.productCves, Object.fromEntries(before.model.productIds.map(id => [id, [before.model.cve]])))) return null
  }
  if (existing.some(item => !before?.model.productIds.includes(item.productId) ||
    item.fixedReleaseId !== (item.productId === 'vbr' ? before.model.vbrReleaseGuidance?.fixedReleaseId : undefined) ||
    !same(item.affectedVersionPrefixes, componentVersionPrefixes(item.productId, before.model)) ||
    item.records.length !== 1 || item.records[0].cve !== after.model.cve || item.records[0].cvssScore !== after.model.cvssScore)) return null
  return { kind: 'component', model: after.model, quotes: after.quotes, records: [],
    checks: ['recognized-component-advisory-envelope', 'explicit-component-product-mapping', 'private-fix-prerequisites-not-fixed-builds', 'no-removed-products-or-patch-regressions',
      ...(after.model.vbrReleaseGuidance ? ['explicit-unpatched-vbr-version-and-platform-fix'] : [])],
    summary: after.model.productIds.join(', ') + ': component patch instructions for ' + after.model.cve + '; private fix availability and recovery media independently verified.' }
}

export function applyComponentChange(article, reviewedData) {
  const change = inspectComponentChange(article, reviewedData)
  if (!change) return null
  const next = structuredClone(reviewedData)
  const existing = next.advisories.filter(item => item.articleId === article.articleId)
  const updates = new Map(componentAdvisories(article.articleId, change.model, existing).map(item => [item.productId, item]))
  next.advisories = next.advisories.map(item => {
    if (item.articleId !== article.articleId || !updates.has(item.productId)) return item
    const updated = updates.get(item.productId)
    updates.delete(item.productId)
    return updated
  })
  next.advisories.push(...updates.values())
  next.observationSpecs[article.articleId] = { classification: 'dedicated', productCves: Object.fromEntries(change.model.productIds.map(id => [id, [change.model.cve]])),
    multiProduct: true, contentFingerprint: hash(article.after), componentAdvisory: change.model }
  return { reviewedData: next, ...change }
}

export function reviewedComponentScope({ articleId, text, previousText, policy }) {
  const after = parseComponentAdvisory(articleId, text)
  const before = previousText ? parseComponentAdvisory(articleId, previousText) : null
  if (!after || (previousText && !before) || !policy?.componentAdvisory || policy.contentFingerprint !== hash(text) ||
    !same(policy.componentAdvisory, after.model) || !supportedComponentTransition(before?.model, after.model) ||
    !same(sorted(Object.keys(policy.productCves)), sorted(after.model.productIds)) ||
    Object.values(policy.productCves).some(cves => !same(cves, [after.model.cve]))) return null
  return { productIds: after.model.productIds, hasOutOfScopeProduct: true }
}

