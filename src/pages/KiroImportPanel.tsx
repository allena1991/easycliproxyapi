import { useCallback, useEffect, useState } from 'react';
import { FileDown, Import, LoaderCircle, RefreshCw } from 'lucide-react';
import kiroIcon from '../assets/icons/kiro.svg';
import { formatDate } from '../services/managementApi';
import {
  detectKiroCredentials,
  importKiroCredential,
  kiroAuthMethodKey,
  kiroCredentialLabel,
  kiroCredentialStatus,
  type KiroCredentialDetection,
  type KiroCredentialSummary,
} from '../services/kiroCredentials';
import { useI18n } from '../i18n';

type PanelNotice = {
  message: string;
  tone: 'success' | 'error';
};

const statusMessageKeys = {
  active: 'kiro.status.active',
  refreshing: 'kiro.status.refreshing',
  unknown: 'kiro.status.unknown',
} as const;

const statusPillClasses = {
  active: 'state-pill success',
  refreshing: 'state-pill',
  unknown: 'state-pill update',
} as const;

const sourceMessageKeys = {
  session: 'kiro.source.session',
  cache: 'kiro.source.cache',
} as const;

const authMethodMessageKeys = {
  identityCenter: 'kiro.method.identityCenter',
  builderId: 'kiro.method.builderId',
  social: 'kiro.method.social',
  google: 'kiro.method.google',
  github: 'kiro.method.github',
  imported: 'kiro.method.imported',
} as const;

const warningMessageKeys = {
  unreadable: 'kiro.warning.unreadable',
  tooLarge: 'kiro.warning.tooLarge',
  unparsable: 'kiro.warning.unparsable',
  missingTokens: 'kiro.warning.missingTokens',
  duplicateAccount: 'kiro.warning.duplicateAccount',
} as const;

const coreNoticeKeys = {
  unsupported: 'kiro.core.unsupported',
  unknown: 'kiro.core.unknown',
} as const;

/**
 * Imports the credential the local Kiro IDE or Kiro CLI already signed in with, so the core can
 * serve Kiro models. Kiro exposes no endpoint override, so it is a provider here, never a client.
 */
export function KiroImportPanel() {
  const { t } = useI18n();
  const [detection, setDetection] = useState<KiroCredentialDetection | null>(null);
  const [loading, setLoading] = useState(true);
  const [importingPath, setImportingPath] = useState<string | null>(null);
  const [notice, setNotice] = useState<PanelNotice | null>(null);

  // `keepNotice` is set when reloading after an import, so a failed reload cannot erase the
  // outcome of the import itself.
  const load = useCallback(async (options: { keepNotice?: boolean } = {}) => {
    setLoading(true);
    try {
      setDetection(await detectKiroCredentials());
    } catch (error) {
      if (!options.keepNotice) {
        setNotice({ message: String(error), tone: 'error' });
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const runImport = async (credential: KiroCredentialSummary) => {
    setImportingPath(credential.path);
    setNotice(null);
    try {
      const result = await importKiroCredential(credential.path);
      setNotice({ message: t('kiro.imported', { file: result.fileName }), tone: 'success' });
      await load({ keepNotice: true });
    } catch (error) {
      setNotice({ message: t('kiro.importFailed', { error: String(error) }), tone: 'error' });
    } finally {
      setImportingPath(null);
    }
  };

  const credentials = detection?.credentials ?? [];
  const warnings = detection?.warnings ?? [];
  const coreNoticeKey =
    detection && detection.coreSupport !== 'supported'
      ? coreNoticeKeys[detection.coreSupport]
      : null;

  return (
    <section className="panel oauth-card kiro-panel">
      <div className="provider-title-row">
        <img src={kiroIcon} alt="" className="provider-logo" />
        <div>
          <h2>{t('kiro.title')}</h2>
          <span title={detection?.cacheDirectory}>
            {detection?.cacheDirectory || t('kiro.subtitle')}
          </span>
        </div>
        <button
          type="button"
          className="secondary-button compact-button"
          onClick={() => void load()}
          disabled={loading || importingPath !== null}
        >
          {loading ? (
            <LoaderCircle size={15} className="spin" />
          ) : (
            <RefreshCw size={15} aria-hidden="true" />
          )}
          {t('kiro.refresh')}
        </button>
      </div>

      <div className="oauth-card-body">
        <p className="oauth-hint">{t('kiro.hint')}</p>

        {coreNoticeKey ? <div className="inline-notice">{t(coreNoticeKey)}</div> : null}

        {notice ? <div className={`inline-notice ${notice.tone}`}>{notice.message}</div> : null}

        {loading && !detection ? (
          <div className="management-empty">
            <LoaderCircle size={22} className="spin" />
            <strong>{t('kiro.detecting')}</strong>
          </div>
        ) : credentials.length === 0 ? (
          <div className="management-empty">
            <FileDown size={22} />
            <strong>{t('kiro.empty.title')}</strong>
            <span>{t('kiro.empty.hint')}</span>
          </div>
        ) : (
          <div className="kiro-credential-list">
            {credentials.map((credential) => {
              const status = kiroCredentialStatus(credential);
              const importing = importingPath === credential.path;
              return (
                <article className="kiro-credential-row" key={credential.path}>
                  <div className="kiro-credential-main">
                    <div className="kiro-credential-title">
                      <strong title={kiroCredentialLabel(credential)}>
                        {kiroCredentialLabel(credential)}
                      </strong>
                      <span className={statusPillClasses[status]}>
                        {t(statusMessageKeys[status])}
                      </span>
                    </div>
                    <span>
                      {t(authMethodMessageKeys[kiroAuthMethodKey(credential.authMethod)])}
                      {' · '}
                      {t(sourceMessageKeys[credential.source])}
                      {' · '}
                      {credential.region}
                    </span>
                  </div>
                  <div className="kiro-credential-meta">
                    <span>
                      {credential.expiresAt
                        ? t('kiro.expiresAt', { time: formatDate(credential.expiresAt) })
                        : t('kiro.expiresAtUnknown')}
                    </span>
                    <span title={credential.fileName}>{credential.fileName}</span>
                  </div>
                  <button
                    type="button"
                    className="secondary-button compact-button"
                    onClick={() => void runImport(credential)}
                    disabled={importingPath !== null}
                  >
                    {importing ? (
                      <LoaderCircle size={15} className="spin" />
                    ) : (
                      <Import size={15} aria-hidden="true" />
                    )}
                    {importing ? t('kiro.importing') : t('kiro.import')}
                  </button>
                </article>
              );
            })}
          </div>
        )}

        {warnings.length > 0 ? (
          <p className="page-footnote">
            {t('kiro.warnings', { count: warnings.length })}
            {warnings.map((warning) => (
              <span className="kiro-credential-warning" key={`${warning.reason}-${warning.path}`}>
                {t(warningMessageKeys[warning.reason], { path: warning.path })}
              </span>
            ))}
          </p>
        ) : null}
      </div>
    </section>
  );
}
