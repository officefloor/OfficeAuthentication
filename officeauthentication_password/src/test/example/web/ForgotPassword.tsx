import { type FormEvent, useState } from 'react';
import { send } from './api';
import { Recaptcha } from './Recaptcha';

export function ForgotPassword({ onSent }: { onSent: (username: string) => void }) {
  const [username, setUsername] = useState('');
  const [captcha, setCaptcha] = useState<string | null>(null);
  const [tries, setTries] = useState(0);
  const [said, setSaid] = useState('');

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    try {
      await send<undefined>('POST', '/api/auth/password/forgot', { username, captcha });
      onSent(username);
    } catch {
      setSaid('The code could not be sent. Please tick the box and try again.');
      setCaptcha(null);
      setTries(tries + 1);
    }
  };

  return (
    <form onSubmit={submit}>
      <label>
        Your user name or email <input value={username} onChange={(event) => setUsername(event.target.value)} required />
      </label>
      <Recaptcha
        key={tries}
        onToken={setCaptcha}
        onFailed={() => setSaid('The check that you are a person did not load. Please reload the page.')}
      />
      <button type="submit" disabled={!captcha}>
        Send me a code
      </button>
      {said && <p role="alert">{said}</p>}
    </form>
  );
}
