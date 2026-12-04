import { lazy, Suspense, useEffect, useState } from 'react';
import { request, errorMessage, type Session } from './api/client';
import Workspace from './components/Workspace';
import LoadingSkeleton from './components/LoadingSkeleton';
import SignInPage from './pages/SignInPage';
import NewAnalysisPage from './pages/NewAnalysisPage';
import HistoryPage from './pages/HistoryPage';
import './workspace.css';

const AnalysisStatusPage = lazy(() => import('./pages/AnalysisStatusPage'));
const FindingsPage = lazy(() => import('./pages/FindingsPage'));
const ComponentsPage = lazy(() => import('./pages/ComponentsPage'));
const GraphPage = lazy(() => import('./pages/GraphPage'));
const TelemetryPage = lazy(() => import('./pages/TelemetryPage'));

export default function App() {
  const [hash, setHash] = useState(window.location.hash);
  const [session, setSession] = useState<Session>();
  const [error, setError] = useState(''),
    [busy, setBusy] = useState(false);
  async function loadSession() {
    setError('');
    try {
      setSession(await request<Session>('/auth/me'));
    } catch (failure) {
      setError(errorMessage(failure));
    }
  }
  useEffect(() => {
    void loadSession();
    const changed = () => setHash(window.location.hash);
    const expired = () => {
      setSession((value) => value && { ...value, account: null });
      window.location.hash = '';
    };
    window.addEventListener('hashchange', changed);
    window.addEventListener('smartsca:session-expired', expired);
    return () => {
      window.removeEventListener('hashchange', changed);
      window.removeEventListener('smartsca:session-expired', expired);
    };
  }, []);
  async function signOut() {
    setBusy(true);
    try {
      await request('/auth/logout', { method: 'POST' });
      setSession((value) => value && { ...value, account: null });
      window.location.hash = '';
    } catch (failure) {
      setError(errorMessage(failure));
    } finally {
      setBusy(false);
    }
  }
  if (!session)
    return (
      <main className="auth-main">
        {error ? (
          <p role="alert">
            {error}
            <button onClick={() => void loadSession()}>Reintentar</button>
          </p>
        ) : (
          <LoadingSkeleton label="Comprobando sesión…" variant="session" />
        )}
      </main>
    );
  if (!session.account)
    return (
      <main className="auth-main">
        <SignInPage
          signedIn={(account) => {
            setSession({ ...session, account });
            window.location.hash = '';
          }}
        />
      </main>
    );
  const route = /^#analysis\/([^/?]+)(?:\/(components|graph|findings))?(?:\?(.*))?$/.exec(hash);
  const id = route?.[1] ?? '',
    path = route?.[2]
      ? `/${route[2]}`
      : route
        ? ''
        : hash.startsWith('#history')
          ? 'history'
          : hash === '#telemetry'
            ? 'telemetry'
            : 'new';
  return (
    <Workspace
      key={session.account.id}
      id={id}
      path={path}
      query={route?.[3] ?? ''}
      account={session.account}
      signOut={() => void signOut()}
      busy={busy}
    >
      {error && <p role="alert">{error}</p>}
      <Suspense fallback={<LoadingSkeleton label="Abriendo vista…" />}>
        {id ? (
          path === '/findings' ? (
            <FindingsPage id={id} />
          ) : path === '/components' ? (
            <ComponentsPage id={id} />
          ) : path === '/graph' ? (
            <GraphPage id={id} />
          ) : (
            <AnalysisStatusPage id={id} />
          )
        ) : path === 'telemetry' ? (
          session.account.role === 'TECHNICAL' ? (
            <TelemetryPage />
          ) : (
            <p role="alert">No tienes acceso a la telemetría global.</p>
          )
        ) : path === 'history' ? (
          <HistoryPage query={hash.split('?')[1] ?? ''} />
        ) : (
          <NewAnalysisPage />
        )}
      </Suspense>
    </Workspace>
  );
}
