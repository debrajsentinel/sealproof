import { bytesToHex, sha256Hex } from '../../shared/utils';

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
    role: 'Licensed ESP profile (staging URL template)',
    specVersion: 'CCA eSign 2.1',
    authModes: ['1', '2', '3'],
    endpointTemplate: 'https://es-staging.cdac.in/esignlevel1/2.1/form/signdoc',
  },
  {
    id: 'protean_nsdl',
    name: 'Protean (formerly NSDL e-Gov)',
    role: 'Licensed ESP profile (reference template)',
    specVersion: 'CCA eSign 2.1',
    authModes: ['1', '2', '3'],
    endpointTemplate: 'https://esign.egov-nsdl.com/nsdl-esp/authenticate/esign-doc/',
  },
  {
    id: 'emudhra',
    name: 'eMudhra eSign Gateway',
    role: 'Licensed ESP profile (reference template)',
    specVersion: 'CCA eSign 2.1',
    authModes: ['1', '2', '3'],
    endpointTemplate: 'https://gateway.emsigner.com/eMsecure/V3_0/Index',
  },
  {
    id: 'capricorn',
    name: 'Capricorn Identity Services',
    role: 'Licensed ESP profile (reference template)',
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
  /** Always accurately reflects that XMLDSig + licensed ASP gateway callback are not active without certification. */
  mode: 'asp_id_supplied_unsigned_xml' | 'spec_ready_sandbox';
  notice: string;
}

function generateCsprngTxnSuffix(): string {
  const buf = new Uint8Array(6);
  crypto.getRandomValues(buf);
  return bytesToHex(buf).toUpperCase();
}

/**
 * Builds a CCA India eSign v2.1 XML request preview using ONLY the SHA-256 document digest.
 * Uses CSPRNG for transaction IDs and never accepts Aadhaar numbers, VIDs, OTPs, or biometrics.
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
    ).padStart(2, '0')}-${generateCsprngTxnSuffix()}`;

  const rawAspId = params.aspId?.trim() ?? '';
  const hasAspId = Boolean(rawAspId && rawAspId !== 'YOUR-CCA-LICENSED-ASP-ID');
  const aspId = hasAspId ? rawAspId : 'YOUR-CCA-LICENSED-ASP-ID';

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
    mode: hasAspId ? 'asp_id_supplied_unsigned_xml' : 'spec_ready_sandbox',
    notice: hasAspId
      ? 'ASP ID is inserted, but this XML envelope is UNSIGNED. Sign with your CCA-registered ASP XMLDSig private key and validate the ESP callback before legal use.'
      : 'Sandbox/preview mode only. No CCA ASP credentials, XMLDSig signing, or ESP callback verification are active. This output is NOT a legally valid Aadhaar eSign.',
  };
}
