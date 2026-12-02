/* Operator Login & Registration controller (bcrypt-backed) */

document.addEventListener('DOMContentLoaded', () => {
  const { apiFetch, escapeHtml, setButtonLoading, showToast } = window.CipherVault;

  const loginForm = document.getElementById('login-form');
  const loginResult = document.getElementById('login-result');
  const registerForm = document.getElementById('register-form');
  const registerResult = document.getElementById('register-result');

  if (loginForm) {
    loginForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const btn = loginForm.querySelector('button[type="submit"]');
      const identifier = document.getElementById('login-identifier').value.trim();
      const password = document.getElementById('login-password').value;

      setButtonLoading(btn, true, 'Signing In...');
      loginResult.classList.add('hidden');

      try {
        const res = await apiFetch('/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ identifier, password }),
        });
        loginResult.className = 'result-box success';
        loginResult.innerHTML = `<div class="result-header"><span>Signed in as ${escapeHtml(res.user.username)}</span></div><p>Redirecting to Dashboard...</p>`;
        loginResult.classList.remove('hidden');
        showToast('Authentication verified via bcrypt.', 'success');
        setTimeout(() => {
          window.location.href = '/dashboard';
        }, 700);
      } catch (err) {
        loginResult.className = 'result-box error';
        loginResult.innerHTML = `<div class="result-header"><span>Sign In Failed</span></div><p>${escapeHtml(err.message)}</p>`;
        loginResult.classList.remove('hidden');
        showToast(err.message, 'error');
      } finally {
        setButtonLoading(btn, false);
      }
    });
  }

  if (registerForm) {
    registerForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const btn = registerForm.querySelector('button[type="submit"]');
      const username = document.getElementById('reg-username').value.trim();
      const email = document.getElementById('reg-email').value.trim();
      const password = document.getElementById('reg-password').value;

      setButtonLoading(btn, true, 'Creating Account...');
      registerResult.classList.add('hidden');

      try {
        const res = await apiFetch('/api/auth/register', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username, email, password }),
        });
        registerResult.className = 'result-box success';
        registerResult.innerHTML = `<div class="result-header"><span>Account Created</span></div><p>Signed in as ${escapeHtml(res.user.username)}. Redirecting...</p>`;
        registerResult.classList.remove('hidden');
        showToast('Operator registered with bcrypt.', 'success');
        setTimeout(() => {
          window.location.href = '/dashboard';
        }, 700);
      } catch (err) {
        registerResult.className = 'result-box error';
        registerResult.innerHTML = `<div class="result-header"><span>Registration Failed</span></div><p>${escapeHtml(err.message)}</p>`;
        registerResult.classList.remove('hidden');
        showToast(err.message, 'error');
      } finally {
        setButtonLoading(btn, false);
      }
    });
  }
});
