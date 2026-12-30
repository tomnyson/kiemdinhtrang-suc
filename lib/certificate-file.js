const IMAGE_TYPES = new Set(['image/png', 'image/jpeg', 'image/webp']);

const DETAILS = [
  { key: 'result', label: 'Result', labelZh: '鉴定结果' },
  { key: 'mass', label: 'Total mass', labelZh: '总质量' },
  { key: 'density', label: 'Density', labelZh: '密度' },
  { key: 'refraction', label: 'Refractive index', labelZh: '折射率' },
  { key: 'optical', label: 'Optical character', labelZh: '光性特征' },
  { key: 'spectrum', label: 'Absorption spectrum', labelZh: '吸收光谱' },
  { key: 'magnification', label: 'Magnification', labelZh: '放大检查' },
  { key: 'standard', label: 'Standard', labelZh: '检验依据' },
  { key: 'remarks', label: 'Remarks', labelZh: '备注' }
];

/** A problem with what the admin entered; the message is safe to show. */
export class CertificateInputError extends Error {}

const bareHost = (host) => String(host || '').toLowerCase().replace(/^www\./, '');

/** Reads the certificate fields stored as JSON in `products.description`. */
export function parseFields(description) {
  try {
    const parsed = JSON.parse(description || '{}');
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

/** Lists the details to show, without blanks and the ***** placeholder. */
export function listDetails(fields) {
  return DETAILS
    .map(({ key, label, labelZh }) => ({ label, labelZh, value: String(fields[key] ?? '').trim() }))
    .filter(({ value }) => value && !/^\*+$/.test(value));
}

export function checkCertificateImage(file) {
  if (!IMAGE_TYPES.has(file.mimetype)) {
    throw new CertificateInputError('The certificate file must be a PNG, JPG or WebP image.');
  }
}

/**
 * Checks who issued the certificate and where it can be confirmed.
 * The link must leave this website, so a visitor can check the copy independently.
 */
export function readIssuer(fields, ownHosts) {
  const issuer = String(fields.issuer || '').trim();
  if (!issuer) throw new CertificateInputError('Enter the lab that issued the certificate.');

  let url;
  try {
    url = new URL(String(fields.issuerUrl || '').trim());
  } catch {
    throw new CertificateInputError('Enter the full link to the lab\'s check page, starting with https://.');
  }
  if (!['http:', 'https:'].includes(url.protocol)) {
    throw new CertificateInputError('The lab\'s check page link must start with http:// or https://.');
  }
  if (ownHosts.map(bareHost).includes(bareHost(url.hostname))) {
    throw new CertificateInputError('The check page must be on the issuing lab\'s website, not on this one.');
  }
  return { issuer, issuerUrl: url.toString() };
}
