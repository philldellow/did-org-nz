import { calculateJwkThumbprint } from './jose.js';

export function publicAnchor(input) {
  if (!input || input.kty !== 'AKP' || input.alg !== 'ML-DSA-87' ||
      typeof input.pub !== 'string' || Object.keys(input).some(
        key => !['kty', 'alg', 'pub', 'kid', 'use', 'key_ops'].includes(key)))
    throw new Error('Import only an ML-DSA-87 public AKP JWK; private key material is forbidden');
  return {kty:'AKP', alg:'ML-DSA-87', pub:input.pub};
}

// This fingerprint is trusted only when the setup link/QR came from the owner
// through an independent channel. It is never obtained from website metadata.
export function parseOwnerSetup(fragment, config) {
  const params = new URLSearchParams(fragment.replace(/^#/, ''));
  if (!params.has('setup')) return null;
  if (fragment.length > 512 || params.size !== 3 ||
      [...params.keys()].some(key => !['setup','deployment','fingerprint'].includes(key)) ||
      ['setup','deployment','fingerprint'].some(key => params.getAll(key).length !== 1) ||
      params.get('setup') !== '1' ||
      !/^[A-Za-z0-9_-]{43}$/.test(params.get('fingerprint') || ''))
    throw new Error('This owner setup code is invalid. Ask the owner for a new QR.');
  if (!config.deploymentId || params.get('deployment') !== config.deploymentId)
    throw new Error('This owner setup code belongs to a different deployment.');
  return {fingerprint:params.get('fingerprint'), deploymentId:params.get('deployment')};
}

export async function loadOwnerSetup(setup, config, fetcher = fetch) {
  if (setup.deploymentId !== config.deploymentId)
    throw new Error('Owner setup deployment does not match this wallet.');
  const response = await fetcher(config.issuer + '/public/owner-anchor.json', {
    redirect:'error', credentials:'omit', cache:'no-store', signal:AbortSignal.timeout(5000),
  });
  if (!response.ok) throw new Error('The owner public key is unavailable. Please retry.');
  // Bound the response before parsing, including responses without Content-Length.
  const reader = response.body.getReader();
  let size = 0;
  const chunks = [];
  try {
    while (true) {
      const {done, value} = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > 20000) throw new Error('Owner public key response is too large.');
      chunks.push(value);
    }
  } finally { await reader.cancel(); }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {bytes.set(chunk, offset); offset += chunk.length;}
  const anchor = publicAnchor(JSON.parse(new TextDecoder().decode(bytes)));
  if (await calculateJwkThumbprint(anchor) !== setup.fingerprint)
    throw new Error('The public key does not match the owner setup QR. Nothing has been pinned.');
  return anchor;
}
