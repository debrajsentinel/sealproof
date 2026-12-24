export type Locale = 'en' | 'bn';

export interface Translations {
  brand: string;
  skipToContent: string;
  nav: {
    sign: string;
    verify: string;
    envelopes: string;
    developers: string;
    admin: string;
    cta: string;
  };
  hero: {
    eyebrow: string;
    titleLine1: string;
    titleLine2: string;
    subtitle: string;
    primaryCta: string;
    secondaryCta: string;
    proofLine: string;
  };
  problem: {
    eyebrow: string;
    title: string;
    body: string;
    oldLabel: string;
    oldItems: string[];
    newLabel: string;
    newItems: string[];
  };
  taglineReveal: string;
  benefits: {
    eyebrow: string;
    title: string;
    items: Array<{ title: string; detail: string }>;
  };
  howItWorks: {
    eyebrow: string;
    title: string;
    steps: Array<{ step: string; title: string; detail: string }>;
  };
  architecture: {
    eyebrow: string;
    title: string;
    subtitle: string;
    cards: Array<{ title: string; detail: string; spec: string }>;
  };
  faq: {
    eyebrow: string;
    title: string;
    items: Array<{ q: string; a: string }>;
  };
  riskReversal: {
    title: string;
    subtitle: string;
    primaryCta: string;
    note: string;
  };
  footer: {
    tagline: string;
    product: string;
    legal: string;
    privacy: string;
    terms: string;
    cookies: string;
    security: string;
    copyright: string;
  };
  cookieBanner: {
    title: string;
    body: string;
    accept: string;
    reject: string;
    learnMore: string;
  };
}

export const translations: Record<Locale, Translations> = {
  en: {
    brand: 'SealProof',
    skipToContent: 'Skip to main content',
    nav: {
      sign: 'Sign PDF',
      verify: 'Verify',
      envelopes: 'Multi party',
      developers: 'API',
      admin: 'Admin',
      cta: 'Sign a PDF',
    },
    hero: {
      eyebrow: 'Zero knowledge hybrid signing',
      titleLine1: 'Sign every PDF with',
      titleLine2: 'dual cryptographic proof',
      subtitle:
        'Your document and private key never leave the browser. Combine classical PAdES signatures with post quantum ML DSA proofs, hardware passkeys, and a public transparency log.',
      primaryCta: 'Sign a PDF locally',
      secondaryCta: 'Verify a document',
      proofLine: 'Local browser execution using PAdES PKCS#7, ECDSA P-256, and FIPS 204 ML-DSA-65',
    },
    problem: {
      eyebrow: 'Why standard PDF signing falls short',
      title: 'Stop uploading confidential contracts to remote signing servers',
      body: 'Most online PDF tools ask you to send raw files and keys to third party clouds, leaving sensitive agreements exposed and tied to classical algorithms alone.',
      oldLabel: 'Conventional cloud signers',
      oldItems: [
        'Raw PDF files stored on external servers',
        'Single classical algorithm without quantum resilience',
        'Opaque database rows instead of verifiable hash chains',
        'Account walls required for simple verification checks',
      ],
      newLabel: 'SealProof hybrid architecture',
      newItems: [
        'Signing runs strictly inside browser memory with zero uploads',
        'Dual PAdES PKCS#7 plus post quantum ML DSA signature binding',
        'Append only hash ledger linking every anchored timestamp',
        'Instant public QR and ByteRange verification for anyone',
      ],
    },
    taglineReveal:
      'Every contract deserves mathematical proof that survives both today and quantum computers tomorrow. Private files stay with you while verification stays open to everyone.',
    benefits: {
      eyebrow: 'Core guarantees',
      title: 'Built for privacy first legal and engineering teams',
      items: [
        {
          title: 'Zero upload local signing',
          detail:
            'Every PDF byte and private key stays inside your browser session. Only a 64 character SHA-256 digest crosses the network when you opt to anchor a proof.',
        },
        {
          title: 'Dual classical and post quantum proofs',
          detail:
            'Embed a real detached PKCS#7 ByteRange signature for standard PDF readers alongside a FIPS 204 ML-DSA-65 signature inside the attached proof manifest.',
        },
        {
          title: 'Hardware passkey and certificate support',
          detail:
            'Bind platform WebAuthn authenticators directly to the document hash, import existing PKCS#12 archives locally, or mint a fresh dual keypair in seconds.',
        },
        {
          title: 'Public tamper evident transparency log',
          detail:
            'Each anchored event chains onto the prior Merkle entry hash with an attested timestamp receipt so any party can detect silent edits or backdating.',
        },
      ],
    },
    howItWorks: {
      eyebrow: 'How it works',
      title: 'Three deliberate steps from draft to verifiable seal',
      steps: [
        {
          step: '01',
          title: 'Load your PDF locally',
          detail:
            'Drop any PDF into the browser studio. SealProof calculates its SHA-256 fingerprint immediately without uploading a single byte.',
        },
        {
          step: '02',
          title: 'Choose your signing identity',
          detail:
            'Generate a dual classical and post quantum keypair, unlock a local PKCS#12 certificate, or bind a hardware WebAuthn passkey.',
        },
        {
          step: '03',
          title: 'Seal, download, and optionally anchor',
          detail:
            'Receive a signed PDF with a visible QR stamp, embedded PKCS#7 ByteRange dictionary, and an optional hash only transparency log link.',
        },
      ],
    },
    architecture: {
      eyebrow: 'Cryptographic stack',
      title: 'Transparent standards without hidden cloud dependencies',
      subtitle: 'Inspect every layer that protects integrity, identity, and long term verifiability.',
      cards: [
        {
          title: 'Classical document layer',
          detail: 'Detached CMS signature placed inside standard PDF ByteRange and Contents structures.',
          spec: 'PAdES / PKCS#7 / RSA-2048',
        },
        {
          title: 'Post quantum layer',
          detail: 'Lattice based digital signature over the canonical signing manifest binding doc hash and identity.',
          spec: 'ML-DSA-65 (FIPS 204)',
        },
        {
          title: 'Hardware binding',
          detail: 'Optional WebAuthn ceremony attaches platform authenticator proof directly to the PDF digest.',
          spec: 'WebAuthn / TPM / Passkey',
        },
        {
          title: 'Transparency ledger',
          detail: 'Hash only append chain with signed timestamp metadata for public QR code lookup.',
          spec: 'SHA-256 Chain / RFC 3161 Layout',
        },
      ],
    },
    faq: {
      eyebrow: 'Questions and answers',
      title: 'Plain answers before you sign anything sensitive',
      items: [
        {
          q: 'Does SealProof ever upload my PDF file to a server?',
          a: 'No. Reading, hashing, stamping, PKCS#7 packaging, and ML-DSA-65 signing run entirely inside your browser. If you anchor to the transparency log, only cryptographic hashes and display labels are transmitted.',
        },
        {
          q: 'Is a self signed certificate trusted automatically inside desktop PDF readers?',
          a: 'Self signed signatures prove mathematical integrity and detect tampering immediately, while desktop readers show an unknown issuer until you trust the certificate or upload a certificate issued by a recognized authority via PKCS#12.',
        },
        {
          q: 'Why combine classical PAdES with post quantum ML-DSA-65?',
          a: 'Classical signatures keep compatibility with existing verification tools, while ML-DSA-65 protects long lived contracts against future quantum attacks targeting RSA or elliptic curves.',
        },
        {
          q: 'What does the RFC 3161 edge timestamp receipt guarantee?',
          a: 'Our built in endpoint returns an edge attested timestamp proof structured around RFC 3161 fields so you can verify ordering inside the transparency log. Regulated industries requiring statutory qualified timestamps should pair it with an accredited third party TSA.',
        },
        {
          q: 'Can multiple parties sign the same document hash?',
          a: 'Yes. Create a multi party envelope using only the SHA-256 digest of your PDF, assign ordered signer slots, and share unique invite links so every co signature anchors into the same chain.',
        },
        {
          q: 'How does anyone verify a signed file later?',
          a: 'Open the Verify page, drop the signed PDF to check both its embedded ByteRange PKCS#7 signature and ML-DSA-65 manifest locally, or scan the printed QR code to match hashes against the public transparency log.',
        },
        {
          q: 'What happens if someone changes even one byte inside the PDF?',
          a: 'The recomputed ByteRange SHA-256 digest will no longer match the embedded PKCS#7 message digest, and verification immediately flags the file as tampered.',
        },
        {
          q: 'Is the admin console protected against unauthorized URL access?',
          a: 'Yes. All admin API routes enforce server side HMAC signed HttpOnly SameSite=Strict session cookies, PBKDF2 password verification, strict Zod input validation, rate limiting, and fail closed behavior when secrets are absent.',
        },
      ],
    },
    riskReversal: {
      title: 'Test the complete signing and verification flow with zero signup',
      subtitle: 'Open the local studio, generate keys in browser memory, sign any sample PDF, and inspect the live ByteRange verification report immediately.',
      primaryCta: 'Open signing studio',
      note: 'No credit card required. No file upload required. Local signing works offline once loaded.',
    },
    footer: {
      tagline: 'Hybrid zero knowledge PDF signing built on open cryptographic standards.',
      product: 'Platform',
      legal: 'Legal and security',
      privacy: 'Privacy policy',
      terms: 'Terms of service',
      cookies: 'Cookie policy',
      security: 'Security disclosure',
      copyright: 'SealProof. All rights reserved.',
    },
    cookieBanner: {
      title: 'Minimal cookie notice',
      body: 'We use strictly necessary storage for language preference and protected admin session cookies. We do not run advertising trackers.',
      accept: 'Accept essential',
      reject: 'Keep minimal',
      learnMore: 'Cookie policy',
    },
  },
  bn: {
    brand: 'SealProof',
    skipToContent: 'মূল অংশে যান',
    nav: {
      sign: 'পিডিএফ সাইন',
      verify: 'যাচাই',
      envelopes: 'মাল্টি পার্টি',
      developers: 'এপিআই',
      admin: 'অ্যাডমিন',
      cta: 'পিডিএফ সাইন করুন',
    },
    hero: {
      eyebrow: 'জিরো নলেজ হাইব্রিড সাইনিং',
      titleLine1: 'প্রতিটি পিডিএফ সুরক্ষিত করুন',
      titleLine2: 'দ্বৈত ক্রিপ্টোগ্রাফিক প্রমাণে',
      subtitle:
        'আপনার ফাইল এবং প্রাইভেট কী কখনো ব্রাউজার ছেড়ে বাইরে যায় না। ক্লাসিক্যাল PAdES সিগনেচারের সাথে পোস্ট কোয়ান্টাম ML DSA প্রমাণ, হার্ডওয়্যার পাসকী এবং পাবলিক ট্রান্সপারেন্সি লগ একসাথে ব্যবহার করুন।',
      primaryCta: 'লোকালি পিডিএফ সাইন করুন',
      secondaryCta: 'ডকুমেন্ট যাচাই করুন',
      proofLine: 'ব্রাউজারেই PAdES PKCS#7, ECDSA P-256 এবং FIPS 204 ML-DSA-65 দিয়ে স্বাক্ষরিত',
    },
    problem: {
      eyebrow: 'সাধারণ পিডিএফ সাইনিং কেন যথেষ্ট নয়',
      title: 'গোপন চুক্তিপত্র আর রিমোট সার্ভারে আপলোড করবেন না',
      body: 'অনেক অনলাইন পিডিএফ টুল আপনার মূল ফাইল ও কী বাইরের ক্লাউডে পাঠাতে বলে, যা গোপনীয় ডকুমেন্টকে ঝুঁকিতে ফেলে এবং ভবিষ্যতের কোয়ান্টাম নিরাপত্তা দেয় না।',
      oldLabel: 'প্রচলিত ক্লাউড সাইনার',
      oldItems: [
        'মূল পিডিএফ ফাইল বাইরের সার্ভারে সংরক্ষিত হয়',
        'কোয়ান্টাম সুরক্ষাবিহীন একটিমাত্র ক্লাসিক্যাল অ্যালগরিদম',
        'যাচাইযোগ্য হ্যাশ চেইনের বদলে সাধারণ ডাটাবেস রেকর্ড',
        'সাধারণ যাচাইয়ের জন্যও অ্যাকাউন্ট খোলার বাধ্যবাধকতা',
      ],
      newLabel: 'SealProof হাইব্রিড আর্কিটেকচার',
      newItems: [
        'কোনো আপলোড ছাড়াই ব্রাউজার মেমোরিতে সম্পূর্ণ সাইনিং',
        'ক্লাসিক্যাল PAdES PKCS#7 ও পোস্ট কোয়ান্টাম ML DSA দ্বৈত স্বাক্ষর',
        'প্রতিটি টাইমস্ট্যাম্প যুক্ত করা অ্যাপেন্ড অনলি হ্যাশ লেজার',
        'যে কারো জন্য তাৎক্ষণিক পাবলিক QR এবং ByteRange যাচাই',
      ],
    },
    taglineReveal:
      'প্রতিটি চুক্তিপত্রের এমন গাণিতিক প্রমাণ থাকা উচিত যা আজ এবং ভবিষ্যতের কোয়ান্টাম কম্পিউটারের যুগেও অটুট থাকে। ফাইল আপনার কাছেই থাকবে আর যাচাই সবার জন্য উন্মুক্ত থাকবে।',
    benefits: {
      eyebrow: 'মূল নিশ্চয়তা',
      title: 'গোপনীয়তা অগ্রাধিকার দেওয়া লিগ্যাল ও ইঞ্জিনিয়ারিং টিমের জন্য তৈরি',
      items: [
        {
          title: 'আপলোড ছাড়াই লোকাল সাইনিং',
          detail:
            'আপনার পিডিএফ এবং প্রাইভেট কী ব্রাউজার সেশনের ভেতরেই থাকে। আপনি ট্রান্সপারেন্সি লগে যুক্ত করতে চাইলে কেবল ৬৪ অক্ষরের SHA-256 হ্যাশ পাঠানো হয়।',
        },
        {
          title: 'ক্লাসিক্যাল ও পোস্ট কোয়ান্টাম দ্বৈত প্রমাণ',
          detail:
            'স্ট্যান্ডার্ড পিডিএফ রিডারের জন্য আসল PKCS#7 ByteRange সিগনেচার এবং সংযুক্ত ম্যানিফেস্টে FIPS 204 ML-DSA-65 স্বাক্ষর একসাথে যুক্ত হয়।',
        },
        {
          title: 'হার্ডওয়্যার পাসকী ও সার্টিফিকেট সাপোর্ট',
          detail:
            'WebAuthn অথেনটিকেটর সরাসরি ডকুমেন্ট হ্যাশে বাইন্ড করুন, লোকাল PKCS#12 সার্টিফিকেট ইম্পোর্ট করুন অথবা তাৎক্ষণিক নতুন দ্বৈত কীপেয়ার তৈরি করুন।',
        },
        {
          title: 'পাবলিক ট্যাম্পার এভিডেন্ট লগ',
          detail:
            'প্রতিটি স্বাক্ষরিত ইভেন্ট পূর্ববর্তী মার্কেল হ্যাশের সাথে যুক্ত থাকে যাতে কোনো নীরব পরিবর্তন বা তারিখ বদলানো সাথে সাথে ধরা পড়ে।',
        },
      ],
    },
    howItWorks: {
      eyebrow: 'যেভাবে কাজ করে',
      title: 'ড্রাফট থেকে যাচাইযোগ্য সিলে তিনটি সহজ ধাপ',
      steps: [
        {
          step: '01',
          title: 'লোকালি পিডিএফ লোড করুন',
          detail:
            'যেকোনো পিডিএফ স্টুডিওতে ড্রপ করুন। একটি বাইটও আপলোড না করে ব্রাউজার সরাসরি তার SHA-256 ফিঙ্গারপ্রিন্ট হিসাব করে।',
        },
        {
          step: '02',
          title: 'সাইনিং পরিচয় নির্বাচন করুন',
          detail:
            'নতুন ক্লাসিক্যাল ও পোস্ট কোয়ান্টাম কীপেয়ার বানান, PKCS#12 সার্টিফিকেট আনলক করুন অথবা হার্ডওয়্যার WebAuthn পাসকী যুক্ত করুন।',
        },
        {
          step: '03',
          title: 'সিল করুন, ডাউনলোড করুন ও লগে যুক্ত করুন',
          detail:
            'ভিজিবল QR স্ট্যাম্প ও PKCS#7 ByteRange ডিকশনারিসহ স্বাক্ষরিত পিডিএফ নিন এবং চাইলে হ্যাশ অনলি ট্রান্সপারেন্সি লিংক তৈরি করুন।',
        },
      ],
    },
    architecture: {
      eyebrow: 'ক্রিপ্টোগ্রাফিক স্ট্যাক',
      title: 'কোনো লুকানো ক্লাউড নির্ভরতা ছাড়াই ওপেন স্ট্যান্ডার্ড',
      subtitle: 'নিরাপত্তা, পরিচয় এবং দীর্ঘমেয়াদী যাচাইয়ের প্রতিটি স্তর পরিষ্কারভাবে দেখুন।',
      cards: [
        {
          title: 'ক্লাসিক্যাল ডকুমেন্ট স্তর',
          detail: 'স্ট্যান্ডার্ড পিডিএফ ByteRange ও Contents কাঠামোয় ডিট্যাচড CMS সিগনেচার।',
          spec: 'PAdES / PKCS#7 / RSA-2048',
        },
        {
          title: 'পোস্ট কোয়ান্টাম স্তর',
          detail: 'ডকুমেন্ট হ্যাশ ও পরিচয় বাইন্ড করা ম্যানিফেস্টে ল্যাটিস ভিত্তিক ডিজিটাল স্বাক্ষর।',
          spec: 'ML-DSA-65 (FIPS 204)',
        },
        {
          title: 'হার্ডওয়্যার বাইন্ডিং',
          detail: 'ঐচ্ছিক WebAuthn ভেরিফিকেশনের মাধ্যমে প্ল্যাটফর্ম অথেনটিকেটর প্রমাণ সংযুক্তি।',
          spec: 'WebAuthn / TPM / Passkey',
        },
        {
          title: 'ট্রান্সপারেন্সি লেজার',
          detail: 'পাবলিক QR কোড যাচাইয়ের জন্য টাইমস্ট্যাম্পসহ হ্যাশ অনলি অ্যাপেন্ড চেইন।',
          spec: 'SHA-256 Chain / RFC 3161 Layout',
        },
      ],
    },
    faq: {
      eyebrow: 'প্রশ্ন ও উত্তর',
      title: 'গুরুত্বপূর্ণ ডকুমেন্ট সাইন করার আগে স্পষ্ট উত্তর',
      items: [
        {
          q: 'SealProof কি কখনো আমার পিডিএফ ফাইল সার্ভারে আপলোড করে?',
          a: 'না। ফাইল পড়া, হ্যাশ তৈরি, স্ট্যাম্প বসানো, PKCS#7 প্যাকেজিং এবং ML-DSA-65 সাইনিং সম্পূর্ণভাবে আপনার ব্রাউজারে ঘটে। লগে যুক্ত করতে চাইলে শুধু ক্রিপ্টোগ্রাফিক হ্যাশ পাঠানো হয়।',
        },
        {
          q: 'সেলফ সাইনড সার্টিফিকেট কি ডেস্কটপ পিডিএফ রিডারে অটোমেটিক ট্রাস্ট হয়?',
          a: 'সেলফ সাইনড সিগনেচার গাণিতিক অখণ্ডতা ও পরিবর্তন ধরা নিশ্চিত করে। কোনো অনুমোদিত সার্টিফিকেট অথরিটির ট্রাস্ট দেখাতে চাইলে নিজের PKCS#12 সার্টিফিকেট আপলোড করুন।',
        },
        {
          q: 'PAdES এর সাথে পোস্ট কোয়ান্টাম ML-DSA-65 কেন ব্যবহার করা হয়?',
          a: 'ক্লাসিক্যাল সিগনেচার বর্তমান রিডারদের সাথে সামঞ্জস্য রাখে এবং ML-DSA-65 ভবিষ্যতের কোয়ান্টাম হামলা থেকে দীর্ঘমেয়াদী চুক্তিপত্রকে সুরক্ষা দেয়।',
        },
        {
          q: 'RFC 3161 এজ টাইমস্ট্যাম্প কী নিশ্চিত করে?',
          a: 'এটি RFC 3161 ফরম্যাটের ফিল্ড অনুযায়ী এজ অ্যাটেস্টেড টাইমস্ট্যাম্প প্রমাণ দেয়। আইনি বাধ্যতামূলক কোয়ালিফায়েড টাইমস্ট্যাম্পের জন্য অনুমোদিত থার্ড পার্টি TSA ব্যবহার করতে পারেন।',
        },
        {
          q: 'একাধিক ব্যক্তি কি একই ডকুমেন্ট হ্যাশে সাইন করতে পারেন?',
          a: 'হ্যাঁ। পিডিএফের SHA-256 হ্যাশ ব্যবহার করে মাল্টি পার্টি এনভেলপ তৈরি করুন, ক্রমানুসারে সাইনার যোগ করুন এবং ইউনিক ইনভাইট লিংক শেয়ার করুন।',
        },
        {
          q: 'পরে যে কেউ কীভাবে স্বাক্ষরিত ফাইল যাচাই করবেন?',
          a: 'Verify পেজে গিয়ে স্বাক্ষরিত পিডিএফ ড্রপ করলে ByteRange PKCS#7 ও ML-DSA-65 দুটিই লোকালি যাচাই হবে। চাইলে QR কোড স্ক্যান করে ট্রান্সপারেন্সি লগেও মিলিয়ে নেওয়া যাবে।',
        },
        {
          q: 'কেউ যদি পিডিএফের ভেতরে মাত্র এক বাইট বদলে দেয় তবে কী হবে?',
          a: 'পুনরায় হিসাব করা ByteRange SHA-256 হ্যাশ আর PKCS#7 ডাইজেস্ট মিলবে না এবং ভেরিফায়ার সাথে সাথে ফাইলটিকে পরিবর্তিত হিসেবে চিহ্নিত করবে।',
        },
        {
          q: 'অ্যাডমিন প্যানেল কি শুধু URL বদলালে খুলে যায়?',
          a: 'না। সব অ্যাডমিন এপিআই সার্ভার সাইড HMAC সাইনড HttpOnly SameSite=Strict কুকি, PBKDF2 পাসওয়ার্ড যাচাই, Zod ভ্যালিডেশন ও রেট লিমিটিং দ্বারা সুরক্ষিত।',
        },
      ],
    },
    riskReversal: {
      title: 'কোনো সাইনআপ ছাড়াই সম্পূর্ণ সাইনিং ও যাচাই পরীক্ষা করুন',
      subtitle: 'লোকাল স্টুডিও খুলুন, ব্রাউজার মেমোরিতে কী তৈরি করুন, যেকোনো পিডিএফ সাইন করুন এবং তাৎক্ষণিক ByteRange ভেরিফিকেশন রিপোর্ট দেখুন।',
      primaryCta: 'সাইনিং স্টুডিও খুলুন',
      note: 'কোনো কার্ডের প্রয়োজন নেই। ফাইল আপলোড ছাড়াই লোকাল সাইনিং কাজ করে।',
    },
    footer: {
      tagline: 'ওপেন ক্রিপ্টোগ্রাফিক স্ট্যান্ডার্ডে নির্মিত জিরো নলেজ হাইব্রিড পিডিএফ সাইনিং।',
      product: 'প্ল্যাটফর্ম',
      legal: 'আইনি ও নিরাপত্তা',
      privacy: 'গোপনীয়তা নীতি',
      terms: 'ব্যবহারের শর্তাবলি',
      cookies: 'কুকি নীতি',
      security: 'নিরাপত্তা প্রকাশ',
      copyright: 'SealProof. সর্বস্বত্ব সংরক্ষিত।',
    },
    cookieBanner: {
      title: 'প্রয়োজনীয় কুকি বিজ্ঞপ্তি',
      body: 'ভাষা নির্বাচন ও সুরক্ষিত অ্যাডমিন সেশন পরিচালনার জন্য কেবল অত্যাবশ্যকীয় স্টোরেজ ব্যবহৃত হয়। কোনো বিজ্ঞাপন ট্র্যাকার নেই।',
      accept: 'প্রয়োজনীয় গ্রহণ করুন',
      reject: 'ন্যূনতম রাখুন',
      learnMore: 'কুকি নীতি',
    },
  },
};
