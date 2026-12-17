import type * as ShieldModule from '@toolveto/shield';
import type * as GatewayModule from 'toolveto-gateway';

const OPTIONAL_RUNTIME_INSTALL_HINT =
  'Runtime proxy commands (`toolveto proxy` / `toolveto wrap` stdio runtime) use optional BUSL-1.1 packages (`@toolveto/shield` and `toolveto-gateway`). ' +
  'Install them explicitly to opt in: npm install @toolveto/shield toolveto-gateway';

export async function loadOptionalShield(): Promise<typeof ShieldModule> {
  try {
    return await import('@toolveto/shield');
  } catch (err: any) {
    const code = err?.code || '';
    if (code === 'ERR_MODULE_NOT_FOUND' || code === 'MODULE_NOT_FOUND') {
      throw new Error(`Optional peer dependency "@toolveto/shield" is not installed. ${OPTIONAL_RUNTIME_INSTALL_HINT}`);
    }
    throw err;
  }
}

export async function loadOptionalGateway(): Promise<typeof GatewayModule> {
  try {
    return await import('toolveto-gateway');
  } catch (err: any) {
    const code = err?.code || '';
    if (code === 'ERR_MODULE_NOT_FOUND' || code === 'MODULE_NOT_FOUND') {
      throw new Error(`Optional peer dependency "toolveto-gateway" is not installed. ${OPTIONAL_RUNTIME_INSTALL_HINT}`);
    }
    throw err;
  }
}
