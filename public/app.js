(function () {
  const loadingView = document.getElementById('loading-view');
  const loggedOutView = document.getElementById('logged-out-view');
  const loggedInView = document.getElementById('logged-in-view');

  const errorBanner = document.getElementById('error-banner');
  const errorText = document.getElementById('error-text');
  const dismissErrorBtn = document.getElementById('dismiss-error');

  const avatarEl = document.getElementById('user-avatar');
  const nameEl = document.getElementById('user-name');
  const handleEl = document.getElementById('user-handle');
  const logoutBtn = document.getElementById('logout-btn');

  function showError(message) {
    errorText.textContent = message;
    errorBanner.classList.remove('hidden');
  }

  function hideError() {
    errorBanner.classList.add('hidden');
    errorText.textContent = '';
  }

  function showView(view) {
    loadingView.classList.add('hidden');
    loggedOutView.classList.add('hidden');
    loggedInView.classList.add('hidden');
    view.classList.remove('hidden');
  }

  function renderUser(user) {
    nameEl.textContent = user.name || user.username || 'X User';
    handleEl.textContent = user.username ? '@' + user.username : '';

    const originalAvatar = user.profile_image_url || '';
    const highResAvatar = originalAvatar.replace('_normal.', '_400x400.');

    avatarEl.alt = (user.name || user.username || 'User') + ' avatar';
    avatarEl.onerror = function () {
      if (avatarEl.src !== originalAvatar && originalAvatar) {
        avatarEl.src = originalAvatar;
      } else {
        avatarEl.onerror = null;
        avatarEl.classList.add('hidden');
      }
    };

    if (highResAvatar) {
      avatarEl.classList.remove('hidden');
      avatarEl.src = highResAvatar;
    } else {
      avatarEl.classList.add('hidden');
    }

    showView(loggedInView);
  }

  async function loadSession() {
    const params = new URLSearchParams(window.location.search);
    const errorParam = params.get('error');
    if (errorParam) {
      showError(errorParam);
      window.history.replaceState({}, document.title, window.location.pathname);
    }

    try {
      const res = await fetch('/api/me', { credentials: 'same-origin' });
      const data = await res.json();
      if (data && data.authenticated && data.user) {
        renderUser(data.user);
      } else {
        showView(loggedOutView);
      }
    } catch (err) {
      showError('Failed to check login status.');
      showView(loggedOutView);
    }
  }

  dismissErrorBtn.addEventListener('click', hideError);

  logoutBtn.addEventListener('click', async function () {
    logoutBtn.disabled = true;
    logoutBtn.textContent = 'Logging out...';
    try {
      await fetch('/api/auth/logout', {
        method: 'POST',
        credentials: 'same-origin',
      });
      hideError();
      showView(loggedOutView);
    } catch (err) {
      showError('Failed to log out. Please try again.');
    } finally {
      logoutBtn.disabled = false;
      logoutBtn.textContent = 'Log out';
    }
  });

  loadSession();
})();
