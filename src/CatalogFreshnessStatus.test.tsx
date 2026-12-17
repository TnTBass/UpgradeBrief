import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import CatalogFreshnessStatus from './CatalogFreshnessStatus'
import snapshot from './data/catalog.snapshot.json'
import type { Catalog } from './lib/catalog-types'

const now = new Date('2026-12-17T18:30:00.000Z')
const validatedAt = '2026-12-17T18:20:50.421Z'

function freshCatalog() {
  const catalog = structuredClone(snapshot) as Catalog
  catalog.generatedAt = validatedAt
  catalog.assembledAt = now.toISOString()
  catalog.productValidation = catalog.productValidation!.map((item) => ({
    ...item, state: 'validated', validatedAt, attemptedAt: now.toISOString(), failureCodes: [],
  }))
  return catalog
}

function render(catalog: Catalog) {
  const product = catalog.products.find((item) => item.id === 'vbr')!
  return renderToStaticMarkup(<CatalogFreshnessStatus catalog={catalog} product={product} now={now} />)
}

describe('catalog freshness status', () => {
  it('uses one timestamp for the selected product in a current catalog', () => {
    const html = render(freshCatalog())
    expect(html).toContain('Catalog current · Veeam Backup &amp; Replication last validated')
    expect(html).toContain(`dateTime="${validatedAt}"`)
    expect(html.match(/<time/g)).toHaveLength(1)
    expect(html).not.toContain('assembled')
    expect(html).not.toContain('role="alert"')
  })

  it('shows a separate warning naming other stale or retained products', () => {
    const catalog = freshCatalog()
    const vspc = catalog.productValidation!.find((item) => item.productId === 'vspc')!
    const vro = catalog.productValidation!.find((item) => item.productId === 'vro')!
    vspc.validatedAt = '2026-12-15T18:00:00.000Z'
    vro.state = 'retained'
    const html = render(catalog)
    expect(html).toContain('Veeam Backup &amp; Replication last validated')
    expect(html).not.toContain('Catalog current')
    expect(html).toContain('role="alert">Catalog warning ·')
    expect(html).toContain('Veeam Recovery Orchestrator (previous data retained)')
    expect(html).toContain('Veeam Service Provider Console (validation due)')
  })

  it('warns on the selected line if its data is outdated and retained', () => {
    const catalog = freshCatalog()
    const vbr = catalog.productValidation!.find((item) => item.productId === 'vbr')!
    vbr.state = 'retained'
    vbr.validatedAt = '2026-12-13T18:00:00.000Z'
    const html = render(catalog)
    expect(html).toContain('role="alert"')
    expect(html).toContain('product data is outdated')
    expect(html).toContain('Previous product data retained')
    expect(html).not.toContain('Catalog warning')
  })

  it('warns immediately when the selected product retains recently validated data', () => {
    const catalog = freshCatalog()
    catalog.productValidation!.find((item) => item.productId === 'vbr')!.state = 'retained'
    const html = render(catalog)
    expect(html).toContain('role="alert"')
    expect(html).toContain('Refresh incomplete')
    expect(html).not.toContain('Catalog current')
  })

  it('names missing validation metadata and uses one alert when both lines warn', () => {
    const catalog = freshCatalog()
    catalog.productValidation = catalog.productValidation!.filter((item) => item.productId !== 'vbr' && item.productId !== 'vro')
    const html = render(catalog)
    expect(html).toContain('Veeam Backup &amp; Replication validation time unavailable')
    expect(html).toContain('Veeam Recovery Orchestrator (validation time unavailable)')
    expect(html.match(/role="alert"/g)).toHaveLength(1)
    expect(html).not.toContain('<time')
  })
})
