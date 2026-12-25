import { sha256Hex } from '../../shared/utils';

export type EspProviderId = 'cdac' | 'protean_nsdl' | 'emudhra' | 'capricorn';
export type EsignAuthMode = '1' | '2' | '3';

export interface EspProviderInfo {
  id: EspProviderId;
  name: string;
  role: string;
  specVersion: 'CCA eSign 2.1';
  authModes: EsignAuthMode[];
  endpointTemplate: string;
}

export const ESP_PROVIDERS: EspProviderInfo[] = [
  {
    id: 'cdac',
    name: 'C-DAC eSign (e-Hastakshar)',
    role: 'Government of India licensed ESP',
    specVersion: 'CCA eSign 2.1',
    authModes: ['1', '2', '3'],
    endpointTemplate: 'https://es-staging.cdac.in/esignlevel1/2.1/form/signdoc',
  },
  {
    id: 'protean_nsdl',
    name: 'Protean (formerly NSDL e-Gov)',
    role: 'CCA licensed ESP',
    specVersion: 'CCA eSign 2.1',
    authModes: ['1', '2', '3'],
    endpointTemplate: 'https://esign.egov-nsdl.com/nsdl-esp/authenticate/esign-doc/',
  },
  {
    id: 'emudhra',
    name: 'eMudhra eSign Gateway',
    role: 'CCA licensed ESP',
    specVersion: 'CCA eSign 2.1',
    authModes: ['1', '2', '3'],
    endpointTemplate: 'https://gateway.emsigner.com/eMsecure/V3_0/Index',
  },
  {
    id: 'capricorn',
    name: 'Capricorn Identity Services',
    role: 'CCA licensed ESP',
    specVersion: 'CCA eSign 2.1',
    authModes: ['1', '2'],
    endpointTemplate: 'https://esign.certificate.digital/esign/2.1/signdoc',
  },
];

function escapeXml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

export interface EsignXmlRequestResult {
  txnId: string;
  timestamp: string;
  esp: EspProviderInfo;
  xml: string;
  xmlSha256: string;
  mode: 'live_asp_configured' | 'spec_ready_sandbox';
  notice: string;
}

/**
 * Builds a standards-aligned CCA India eSign v2.1 XML request envelope using ONLY the SHA-256 hash.
 * Never includes raw PDF bytes or Aadhaar numbers (the holder enters Aadhaar/VID strictly on the licensed ESP page).
 */
export async function buildCcaEsignV21Xml(params: {
  docHash: string;
  docInfo: string;
  espProvider: EspProviderId;
  authMode: EsignAuthMode;
  aspId?: string;
  responseUrl: string;
  txnId?: string;
}): Promise<EsignXmlRequestResult> {
  const esp = ESP_PROVIDERS.find((p) => p.id === params.espProvider) ?? ESP_PROVIDERS[0];
  const now = new Date();
  const timestamp = now.toISOString().slice(0, 19);
  const txnId =
    params.txnId ??
    `SP-ESIGN-${now.getUTCFullYear()}${String(now.getUTCMonth() + 1).padStart(2, '0')}${String(
      now.getUTCDate()
    ).padStart(2, '0')}-${Math.random().toString(16).slice(2, 10).toUpperCase()}`;

  const aspId = params.aspId?.trim() || 'YOUR-CCA-LICENSED-ASP-ID';
  const liveConfigured = Boolean(params.aspId && params.aspId.trim() !== 'YOUR-CCA-LICENSED-ASP-ID');

  const xml = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<Esign ver="2.1" sc="Y" ts="${escapeXml(timestamp)}" txn="${escapeXml(txnId)}" ekycId="" ekycIdType="A" aspId="${escapeXml(aspId)}" AuthMode="${escapeXml(params.authMode)}" responseSigType="pkcs7" responseUrl="${escapeXml(params.responseUrl)}">`,
    '  <Docs>',
    `    <InputHash id="1" hashAlgorithm="SHA256" docInfo="${escapeXml(params.docInfo.slice(0, 80))}">${escapeXml(params.docHash.toLowerCase())}</InputHash>`,
    '  </Docs>',
    '</Esign>',
  ].join('\n');

  const xmlSha256 = await sha256Hex(xml);

  return {
    txnId,
    timestamp,
    esp,
    xml,
    xmlSha256,
    mode: liveConfigured ? 'live_asp_configured' : 'spec_ready_sandbox',
    notice: liveConfigured
      ? 'Sign this XML envelope with your ASP private key before posting to the licensed ESP gateway.'
      : 'No licensed CCA ASP merchant credentials are configured on this public instance. This XML envelope is ready for ASP XMLDSig signing and submission without ever collecting or storing your Aadhaar number.',
  };
}
