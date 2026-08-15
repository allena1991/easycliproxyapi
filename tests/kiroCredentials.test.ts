import { describe, expect, it } from 'bun:test';
import {
  kiroAuthMethodKey,
  kiroCredentialLabel,
  kiroCredentialStatus,
  type KiroCredentialSummary,
} from '../src/services/kiroCredentials';

const credential = (overrides: Partial<KiroCredentialSummary> = {}): KiroCredentialSummary => ({
  path: '/home/dev/.aws/sso/cache/kiro-auth-token.json',
  fileName: 'kiro-google-dev_example.com.json',
  source: 'session',
  email: 'dev@example.com',
  authMethod: 'google',
  provider: 'Google',
  region: 'us-east-1',
  startUrl: '',
  expiresAt: '2026-08-15T13:00:00Z',
  expired: false,
  expiryUnknown: false,
  ...overrides,
});

describe('kiroCredentials', () => {
  it('maps every core auth method to a label key and falls back for unknown ones', () => {
    expect(kiroAuthMethodKey('idc')).toBe('identityCenter');
    expect(kiroAuthMethodKey('builder-id')).toBe('builderId');
    expect(kiroAuthMethodKey('social')).toBe('social');
    expect(kiroAuthMethodKey('google')).toBe('google');
    expect(kiroAuthMethodKey('GitHub')).toBe('github');
    expect(kiroAuthMethodKey(' imported ')).toBe('imported');
    expect(kiroAuthMethodKey('something-new')).toBe('imported');
    expect(kiroAuthMethodKey('')).toBe('imported');
  });

  it('labels a credential by account, then Identity Center host, then file name', () => {
    expect(kiroCredentialLabel(credential())).toBe('dev@example.com');
    expect(
      kiroCredentialLabel(
        credential({ email: '', startUrl: 'https://example.awsapps.com/start' }),
      ),
    ).toBe('example.awsapps.com');
    expect(kiroCredentialLabel(credential({ email: '', startUrl: 'not a url' }))).toBe('not a url');
    expect(kiroCredentialLabel(credential({ email: '  ', startUrl: '' }))).toBe(
      'kiro-google-dev_example.com.json',
    );
  });

  it('reports an expired token as refreshing and an unreadable expiry as unknown', () => {
    expect(kiroCredentialStatus(credential())).toBe('active');
    expect(kiroCredentialStatus(credential({ expired: true }))).toBe('refreshing');
    expect(kiroCredentialStatus(credential({ expiresAt: null, expiryUnknown: true }))).toBe(
      'unknown',
    );
    // An unreadable expiry wins over the derived expired flag, which cannot be trusted then.
    expect(kiroCredentialStatus(credential({ expired: true, expiryUnknown: true }))).toBe('unknown');
  });
});
