import { invoke } from '@tauri-apps/api/core';

/** Whether the installed core can serve Kiro credentials. */
export type KiroCoreSupport = 'supported' | 'unsupported' | 'unknown';

/** Which file in the AWS SSO cache a credential came from. */
export type KiroCredentialSource = 'session' | 'cache';

export type KiroCredentialSummary = {
  path: string;
  /** Name the credential receives inside the core auth directory. */
  fileName: string;
  source: KiroCredentialSource;
  email: string;
  authMethod: string;
  provider: string;
  region: string;
  startUrl: string;
  expiresAt: string | null;
  expired: boolean;
  /** The token records an expiry that could not be read, so `expired` says nothing. */
  expiryUnknown: boolean;
};

/** Why a file that looks like a Kiro token cannot be imported. */
export type KiroCredentialProblem =
  | 'unreadable'
  | 'tooLarge'
  | 'unparsable'
  | 'missingTokens'
  | 'duplicateAccount';

export type KiroCredentialWarning = {
  path: string;
  reason: KiroCredentialProblem;
};

export type KiroCredentialDetection = {
  cacheDirectory: string;
  coreSupport: KiroCoreSupport;
  credentials: KiroCredentialSummary[];
  warnings: KiroCredentialWarning[];
};

export type KiroImportResult = {
  fileName: string;
  email: string;
};

export type KiroAuthMethodKey =
  | 'identityCenter'
  | 'builderId'
  | 'social'
  | 'google'
  | 'github'
  | 'imported';

/** How a credential behaves right now, which is what the status pill shows. */
export type KiroCredentialStatus = 'active' | 'refreshing' | 'unknown';

const authMethodKeys: Record<string, KiroAuthMethodKey> = {
  idc: 'identityCenter',
  'builder-id': 'builderId',
  social: 'social',
  google: 'google',
  github: 'github',
  imported: 'imported',
};

export const detectKiroCredentials = () =>
  invoke<KiroCredentialDetection>('detect_kiro_credentials');

export const importKiroCredential = (path: string) =>
  invoke<KiroImportResult>('import_kiro_credential', { path });

export const kiroAuthMethodKey = (authMethod: string): KiroAuthMethodKey =>
  authMethodKeys[authMethod.trim().toLowerCase()] ?? 'imported';

/**
 * Human label for a credential: the account e-mail when Kiro recorded one, otherwise the
 * Identity Center host, otherwise the generated auth file name.
 */
export const kiroCredentialLabel = (credential: KiroCredentialSummary): string => {
  const email = credential.email.trim();
  if (email) return email;
  const startUrl = credential.startUrl.trim();
  if (startUrl) {
    try {
      return new URL(startUrl).host || startUrl;
    } catch {
      return startUrl;
    }
  }
  return credential.fileName;
};

/**
 * An expired access token is normal: Kiro tokens live about an hour and the core renews them with
 * the refresh token, which every offered credential carries. An expiry that could not be parsed is
 * reported as unknown rather than claimed to be valid.
 */
export const kiroCredentialStatus = (credential: KiroCredentialSummary): KiroCredentialStatus => {
  if (credential.expiryUnknown) return 'unknown';
  return credential.expired ? 'refreshing' : 'active';
};
