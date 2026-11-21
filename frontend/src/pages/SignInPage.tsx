import { useState } from 'react';
import { errorMessage, request } from '../api/client';
import type { Account } from '../api/client';
import BrandMark from '../components/BrandMark';
import { ArrowRight, LoaderCircle } from 'lucide-react';

export default function SignInPage({ signedIn }: { signedIn: (account: Account) => void }) {
  const [register, setRegister] = useState(false);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError('');
    setNotice('');
    setBusy(true);
    try {
      if (register) {
        await request<Account>('/auth/register', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username, password }),
        });
        setPassword('');
        setRegister(false);
        setNotice('Cuenta creada. Ya puedes iniciar sesión.');
      } else {
        const account = await request<Account>('/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            username: username.trim().toLowerCase(),
            password,
          }).toString(),
        });
        setPassword('');
        signedIn(account);
      }
    } catch (failure) {
      setError(errorMessage(failure));
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="auth-shell">
      <div className="auth-branding">
        <a className="auth-wordmark" href="#">
          <BrandMark />
          SmartSCA
        </a>
      </div>
      <div className="auth-form-panel">
        <h1>{register ? 'Crear cuenta' : 'Iniciar sesión'}</h1>
        {error && (
          <p role="alert" className="error-block">
            {error}
          </p>
        )}
        {notice && <p role="status">{notice}</p>}
        <form onSubmit={submit}>
          <label>
            Usuario
            <input
              autoComplete="username"
              placeholder="Tu usuario"
              title="3–32 caracteres: letras, números, punto, guion o guion bajo."
              required
              minLength={3}
              maxLength={32}
              pattern="[A-Za-z0-9][A-Za-z0-9._\-]{2,31}"
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              disabled={busy}
            />
          </label>
          <label>
            Contraseña
            <input
              type="password"
              autoComplete={register ? 'new-password' : 'current-password'}
              title={register ? 'Entre 5 y 128 caracteres.' : undefined}
              required
              minLength={register ? 5 : undefined}
              maxLength={128}
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              disabled={busy}
            />
          </label>
          <button className="auth-submit" disabled={busy} type="submit">
            {busy ? (
              <LoaderCircle className="icon-spin" aria-hidden="true" />
            ) : (
              <ArrowRight aria-hidden="true" />
            )}
            {busy ? 'Procesando…' : register ? 'Registrar cuenta' : 'Entrar'}
          </button>
        </form>
        <button
          className="auth-switch text-button"
          disabled={busy}
          onClick={() => {
            setRegister((v) => !v);
            setError('');
            setNotice('');
            setPassword('');
          }}
        >
          {register ? 'Ya tengo una cuenta' : 'Crear una cuenta'}
        </button>
      </div>
    </section>
  );
}
