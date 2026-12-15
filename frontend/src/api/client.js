const TOKEN_KEY = 'falco_token';
const PUBLIC_PATHS = ['/login', '/register', '/verify-email', '/demo'];

export function getToken() {
  return localStorage.getItem(TOKEN_KEY);
}

export function setToken(token) {
  localStorage.setItem(TOKEN_KEY, token);
}

export function clearToken() {
  localStorage.removeItem(TOKEN_KEY);
}

async function request(endpoint, options = {}) {
  const token = getToken();

  const headers = {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...options.headers
  };

  try {
    const res = await fetch(`/api${endpoint}`, {
      ...options,
      headers
    });

    let data;
    try {
      data = await res.json();
    } catch {
      data = {};
    }

    // only treat 401 as an expired session if we actually sent a token,
    // otherwise it's just a failed login and the form should show the error
    if (res.status === 401 && token) {
      clearToken();
      if (!PUBLIC_PATHS.includes(window.location.pathname)) {
        window.location.href = '/login';
      }
      return { ok: false, error: 'Session expired. Please log in again.' };
    }

    if (res.status === 429) {
      return { ok: false, error: data.error || data.message || 'Too many requests. Please wait a minute and try again.' };
    }

    if (!res.ok) {
      return { ok: false, error: data.error || 'Something went wrong' };
    }

    return { ok: true, data };
  } catch {
    return { ok: false, error: 'Network error. Check your connection.' };
  }
}

const api = {
  get: (endpoint) => request(endpoint, { method: 'GET' }),
  post: (endpoint, body) => request(endpoint, { method: 'POST', body: JSON.stringify(body) })
};

export default api;
