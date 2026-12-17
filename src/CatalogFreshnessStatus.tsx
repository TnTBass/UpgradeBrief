import type { Catalog, Product } from './lib/catalog-types'
import { productFreshness } from './lib/freshness'

const validationDate = new Intl.DateTimeFormat(undefined, {
  year: 'numeric',
  month: 'short',
  day: 'numeric',
  hour: 'numeric',
  minute: '2-digit',
  timeZoneName: 'short',
})

export default function CatalogFreshnessStatus({ catalog, product, now = new Date() }: {
  catalog: Catalog
  product: Product
  now?: Date
}) {
  const status = productFreshness(catalog, product.id, now)
  const warnings = catalog.schemaVersion === 2
    ? catalog.products.filter((item) => item.id !== product.id).flatMap((item) => {
        const freshness = productFreshness(catalog, item.id, now)
        return freshness.state === 'current' ? [] : [{ name: item.name, ...freshness }]
      })
    : []
  const date = status.validatedAt ? new Date(status.validatedAt) : undefined
  const current = status.state === 'current'

  return <>
    <p className={'freshness ' + status.state} role={current ? 'status' : 'alert'} aria-label="Product data freshness">
      {current && !warnings.length && 'Catalog current · '}
      {product.name}{' '}
      {date && Number.isFinite(date.getTime())
        ? <>last validated <time dateTime={status.validatedAt}>{validationDate.format(date)}</time></>
        : 'validation time unavailable'}
      {!current && (' · ' + status.heading)}
      {status.retained && status.ageState === 'outdated' && ' · Previous product data retained'}
      {!current && ' · Check current vendor advisories before acting.'}
    </p>
    {warnings.length > 0 && (
      <p className={'freshness ' + (warnings.some((item) => item.state === 'outdated') ? 'outdated' : 'stale')} role={current ? 'alert' : 'status'}>
        Catalog warning · {warnings.map((item) => {
          const reasons = []
          if (!item.validatedAt) reasons.push('validation time unavailable')
          else if (item.state === 'outdated') reasons.push('data outdated')
          if (item.retained) reasons.push('previous data retained')
          if (!reasons.length) reasons.push('validation due')
          return item.name + ' (' + reasons.join(', ') + ')'
        }).join(' · ')}
      </p>
    )}
  </>
}
