import { BrowserRouter as Router, Routes, Route, Link, Navigate, useLocation, useNavigate } from 'react-router-dom';
import { useState, useEffect, useRef } from 'react';
import type { RefObject } from 'react';
import Dashboard from './pages/Dashboard';
import Search from './pages/Search';
import Lists from './pages/Lists';
import AlertRules from './pages/AlertRules';
import Statistics from './pages/Statistics';
import Insights from './pages/Insights';
import Context from './pages/Context';
import Pdns from './pages/Pdns';
import Settings from './pages/Settings';
import Login from './pages/Login';
import Setup from './pages/Setup';
import { AuthProvider, useAuth } from './contexts/AuthContext';
import { ProtectedRoute } from './components/ProtectedRoute';
import UpdateBanner from './components/UpdateBanner';
import { APP_VERSION } from './version';
import { blockingApi } from './utils/api';
import type { BlockingStatus } from './types';
import { takePostLoginPath } from './utils/postLoginRedirect';

const DURATION_OPTIONS = [
  { label: '1 minute', value: 1 },
  { label: '5 minutes', value: 5 },
  { label: '15 minutes', value: 15 },
  { label: '30 minutes', value: 30 },
  { label: '1 hour', value: 60 },
  { label: 'Indefinitely', value: undefined },
];

type Menu = 'nav' | 'blocking' | 'user';

function Navigation({ darkMode, toggleDarkMode }: { darkMode: boolean; toggleDarkMode: () => void }) {
  const location = useLocation();
  const navigate = useNavigate();
  const { user, logout } = useAuth();

  const [blockingStatuses, setBlockingStatuses] = useState<BlockingStatus[]>([]);
  const [openMenu, setOpenMenu] = useState<Menu | null>(null);
  const [selectedDuration, setSelectedDuration] = useState<number | undefined>(1);
  const [blockingLoading, setBlockingLoading] = useState(false);
  const [countdown, setCountdown] = useState<string | null>(null);
  const navRef = useRef<HTMLElement>(null);
  const dropdownRef = useRef<HTMLDivElement>(null);
  const userMenuRef = useRef<HTMLDivElement>(null);
  const navPanelRef = useRef<HTMLDivElement>(null);
  const navButtonRef = useRef<HTMLButtonElement>(null);
  const blockingButtonRef = useRef<HTMLButtonElement>(null);
  const userButtonRef = useRef<HTMLButtonElement>(null);
  const navOpenedByKeyboard = useRef(false);
  const menuRefs: Record<Menu, { container: RefObject<HTMLElement | null>; panel: RefObject<HTMLElement | null>; trigger: RefObject<HTMLButtonElement | null> }> = {
    nav: { container: navRef, panel: navPanelRef, trigger: navButtonRef },
    blocking: { container: dropdownRef, panel: dropdownRef, trigger: blockingButtonRef },
    user: { container: userMenuRef, panel: userMenuRef, trigger: userButtonRef },
  };

  const navItems = [
    { path: '/', label: 'Dashboard' },
    { path: '/search', label: 'Search' },
    { path: '/pdns', label: 'Lookup' },
    { path: '/statistics', label: 'Statistics' },
    { path: '/insights', label: 'Insights' },
    ...(user?.is_admin ? [
      { path: '/lists', label: 'Lists' },
      { path: '/alerts', label: 'Alert Rules' },
      { path: '/settings', label: 'Settings' },
    ] : []),
  ];
  const currentLabel = navItems.find(item => item.path === location.pathname)?.label;

  useEffect(() => {
    setOpenMenu(null);
  }, [location.pathname]);

  useEffect(() => {
    if (!openMenu) return;
    const { container, panel, trigger } = menuRefs[openMenu];
    if (openMenu === 'nav' && navOpenedByKeyboard.current) {
      panel.current?.querySelector('a')?.focus();
    }
    navOpenedByKeyboard.current = false;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key !== 'Escape') return;
      if (panel.current?.contains(document.activeElement)) trigger.current?.focus();
      setOpenMenu(null);
    };
    const handleClickOutside = (event: MouseEvent) => {
      if (!container.current?.contains(event.target as Node)) setOpenMenu(null);
    };
    document.addEventListener('keydown', handleKeyDown);
    document.addEventListener('mousedown', handleClickOutside);
    return () => {
      document.removeEventListener('keydown', handleKeyDown);
      document.removeEventListener('mousedown', handleClickOutside);
    };
  }, [openMenu]);

  useEffect(() => {
    loadBlockingStatus();
    const interval = setInterval(loadBlockingStatus, 10000);
    return () => clearInterval(interval);
  }, []);

  useEffect(() => {
    const updateCountdown = () => {
      const disabledServer = blockingStatuses.find(s => s.blocking === false && s.auto_enable_at);
      if (disabledServer?.auto_enable_at) {
        const enableAt = new Date(disabledServer.auto_enable_at).getTime();
        const now = Date.now();
        const remaining = Math.max(0, Math.floor((enableAt - now) / 1000));
        if (remaining > 0) {
          const minutes = Math.floor(remaining / 60);
          const seconds = remaining % 60;
          setCountdown(minutes > 0 ? `${minutes}m ${seconds}s` : `${seconds}s`);
        } else {
          setCountdown(null);
        }
      } else {
        setCountdown(null);
      }
    };

    updateCountdown();
    const interval = setInterval(updateCountdown, 1000);
    return () => clearInterval(interval);
  }, [blockingStatuses]);

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  const loadBlockingStatus = async () => {
    try {
      const response = await blockingApi.getStatus();
      setBlockingStatuses(response.servers);
    } catch (err) {
      console.error('Failed to load blocking status:', err);
    }
  };

  const handleDisable = async () => {
    try {
      setBlockingLoading(true);
      await blockingApi.setAllBlocking({ enabled: false, duration_minutes: selectedDuration });
      await loadBlockingStatus();
      closeBlockingMenu();
    } catch (err) {
      console.error('Failed to disable blocking:', err);
    } finally {
      setBlockingLoading(false);
    }
  };

  const handleEnable = async () => {
    try {
      setBlockingLoading(true);
      await blockingApi.setAllBlocking({ enabled: true });
      await loadBlockingStatus();
      closeBlockingMenu();
    } catch (err) {
      console.error('Failed to enable blocking:', err);
    } finally {
      setBlockingLoading(false);
    }
  };

  const anyDisabled = blockingStatuses.some(s => s.blocking === false);
  const anyUnknown = blockingStatuses.some(s => s.blocking === null);
  const hasServers = blockingStatuses.length > 0;
  const serverCount = blockingStatuses.length;

  const getStatusColor = () => {
    if (anyDisabled) return { button: 'bg-red-600 hover:bg-red-700 text-white', dot: 'bg-red-400' };
    if (anyUnknown) return { button: 'bg-yellow-600 hover:bg-yellow-700 text-white', dot: 'bg-yellow-400' };
    return { button: 'bg-gray-700 hover:bg-gray-600 text-gray-200', dot: 'bg-green-400' };
  };
  const statusColors = getStatusColor();

  const closeBlockingMenu = () => setOpenMenu(current => (current === 'blocking' ? null : current));
  const toggleMenu = (menu: Menu) => setOpenMenu(current => (current === menu ? null : menu));
  const navMenuOpen = openMenu === 'nav';
  const dropdownOpen = openMenu === 'blocking';
  const userMenuOpen = openMenu === 'user';
  const isCurrent = (path: string) => location.pathname === path;
  const linkClass = (path: string) =>
    isCurrent(path)
      ? 'bg-gray-900 dark:bg-gray-700 text-white'
      : 'text-gray-300 hover:bg-gray-700 dark:hover:bg-gray-600 hover:text-white';

  return (
    <nav ref={navRef} className="relative bg-gray-800 dark:bg-gray-900">
      <div className="max-w-[1400px] mx-auto px-4 sm:px-6 lg:px-8">
        <div className="flex items-center justify-between h-16">
          <div className="flex items-center min-w-0 flex-1">
            <button
              ref={navButtonRef}
              onClick={(event) => {
                navOpenedByKeyboard.current = !navMenuOpen && event.detail === 0;
                toggleMenu('nav');
              }}
              className="lg:hidden flex-shrink-0 -ml-2 mr-1 p-2 rounded-md text-gray-300 hover:bg-gray-700 dark:hover:bg-gray-600 hover:text-white focus:outline-none focus-visible:ring-2 focus-visible:ring-white"
              aria-label={navMenuOpen ? 'Close menu' : 'Open menu'}
              aria-expanded={navMenuOpen}
              aria-controls="mobile-nav-menu"
            >
              <svg className="h-6 w-6" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                {navMenuOpen ? (
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" />
                ) : (
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 6h16M4 12h16M4 18h16" />
                )}
              </svg>
            </button>
            <div className="flex items-baseline min-w-0 mr-2 lg:mr-0">
              <h1 className="flex-shrink-0 text-white text-lg sm:text-xl font-bold">DNSMon</h1>
              {currentLabel && (
                <span className="lg:hidden ml-2 text-gray-400 text-sm font-medium truncate">
                  · {currentLabel}
                </span>
              )}
            </div>
            <div className="hidden lg:flex ml-10 items-baseline space-x-4 overflow-x-auto">
              {navItems.map((item) => (
                <Link
                  key={item.path}
                  to={item.path}
                  aria-current={isCurrent(item.path) ? 'page' : undefined}
                  className={`${linkClass(item.path)} px-3 py-2 rounded-md text-sm font-medium whitespace-nowrap`}
                >
                  {item.label}
                </Link>
              ))}
            </div>
          </div>
          <div className="flex flex-shrink-0 items-center gap-1 sm:gap-2">
            {hasServers && (
              <div className="lg:relative" ref={dropdownRef}>
                <button
                  ref={blockingButtonRef}
                  onClick={() => toggleMenu('blocking')}
                  aria-expanded={dropdownOpen}
                  disabled={blockingLoading}
                  className={`flex items-center gap-1.5 px-2 sm:px-3 py-1.5 rounded-md text-xs sm:text-sm font-medium transition-colors ${statusColors.button} disabled:opacity-50`}
                >
                  <span className={`w-2 h-2 rounded-full ${statusColors.dot}`} />
                  <span className="hidden sm:inline">
                    {anyDisabled ? (countdown ? `Disabled (${countdown})` : 'Disabled') : 'DNS Blocking'}
                  </span>
                  <span className="sm:hidden">
                    {anyDisabled ? (countdown ? countdown : 'Off') : 'DNS'}
                  </span>
                  <svg className="w-3 h-3 sm:w-4 sm:h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M19 9l-7 7-7-7" />
                  </svg>
                </button>

                {dropdownOpen && (
                  <div className="absolute inset-x-2 top-full lg:inset-x-auto lg:top-auto lg:right-0 lg:mt-2 lg:w-64 bg-white dark:bg-gray-800 rounded-lg shadow-lg border border-gray-200 dark:border-gray-700 z-50">
                    <div className="p-3 border-b border-gray-200 dark:border-gray-700">
                      <h3 className="font-medium text-gray-900 dark:text-white text-sm">DNS Blocking</h3>
                      <p className="text-xs text-gray-500 dark:text-gray-400 mt-0.5">
                        {serverCount} server{serverCount !== 1 ? 's' : ''} configured
                      </p>
                    </div>

                    <div className="p-3 border-b border-gray-200 dark:border-gray-700">
                      <div className="flex items-center justify-between">
                        <span className="text-sm text-gray-700 dark:text-gray-300">Status</span>
                        <div className="flex items-center gap-1.5">
                          <span
                            className={`w-2 h-2 rounded-full ${
                              anyDisabled ? 'bg-red-500' : anyUnknown ? 'bg-yellow-500' : 'bg-green-500'
                            }`}
                          />
                          <span className={`text-sm font-medium ${
                            anyDisabled ? 'text-red-600 dark:text-red-400' :
                            anyUnknown ? 'text-yellow-600 dark:text-yellow-400' :
                            'text-green-600 dark:text-green-400'
                          }`}>
                            {anyDisabled ? 'Disabled' : anyUnknown ? 'Unknown' : 'Enabled'}
                          </span>
                        </div>
                      </div>
                      {countdown && (
                        <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">
                          Re-enables in {countdown}
                        </p>
                      )}
                      {anyDisabled && !countdown && (
                        <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">
                          Disabled indefinitely
                        </p>
                      )}
                    </div>

                    {user?.is_admin ? (
                      anyDisabled ? (
                        <div className="p-3">
                          <button
                            onClick={handleEnable}
                            disabled={blockingLoading}
                            className="w-full px-3 py-2 text-sm bg-green-600 text-white rounded-md hover:bg-green-700 disabled:opacity-50 transition-colors font-medium"
                          >
                            {blockingLoading ? 'Enabling...' : 'Enable Blocking'}
                          </button>
                        </div>
                      ) : (
                        <>
                          <div className="p-3 border-b border-gray-200 dark:border-gray-700">
                            <label className="block text-sm text-gray-700 dark:text-gray-300 mb-1">
                              Disable for
                            </label>
                            <select
                              value={selectedDuration ?? ''}
                              onChange={(e) => setSelectedDuration(e.target.value ? Number(e.target.value) : undefined)}
                              className="w-full px-2 py-1.5 text-sm border border-gray-300 dark:border-gray-600 rounded-md bg-white dark:bg-gray-700 text-gray-900 dark:text-white focus:ring-blue-500 focus:border-blue-500"
                            >
                              {DURATION_OPTIONS.map((option) => (
                                <option key={option.label} value={option.value ?? ''}>
                                  {option.label}
                                </option>
                              ))}
                            </select>
                          </div>
                          <div className="p-3">
                            <button
                              onClick={handleDisable}
                              disabled={blockingLoading}
                              className="w-full px-3 py-2 text-sm bg-red-600 text-white rounded-md hover:bg-red-700 disabled:opacity-50 transition-colors font-medium"
                            >
                              {blockingLoading ? 'Disabling...' : 'Disable Blocking'}
                            </button>
                          </div>
                        </>
                      )
                    ) : (
                      <div className="p-3 text-xs text-gray-500 dark:text-gray-400 text-center">
                        Admin privileges required to change blocking
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}

            <button
              onClick={toggleDarkMode}
              className="flex-shrink-0 p-2 rounded-md text-gray-300 hover:bg-gray-700 dark:hover:bg-gray-600 hover:text-white focus:outline-none focus:ring-2 focus:ring-white"
              aria-label="Toggle dark mode"
            >
              {darkMode ? (
                <svg className="h-5 w-5 sm:h-6 sm:w-6" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 3v1m0 16v1m9-9h-1M4 12H3m15.364 6.364l-.707-.707M6.343 6.343l-.707-.707m12.728 0l-.707.707M6.343 17.657l-.707.707M16 12a4 4 0 11-8 0 4 4 0 018 0z" />
                </svg>
              ) : (
                <svg className="h-5 w-5 sm:h-6 sm:w-6" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M20.354 15.354A9 9 0 018.646 3.646 9.003 9.003 0 0012 21a9.003 9.003 0 008.354-5.646z" />
                </svg>
              )}
            </button>

            {user && (
              <div className="relative" ref={userMenuRef}>
                <button
                  ref={userButtonRef}
                  onClick={() => toggleMenu('user')}
                  aria-expanded={userMenuOpen}
                  className="flex items-center gap-2 px-2 sm:px-3 py-1.5 rounded-md text-gray-300 hover:bg-gray-700 dark:hover:bg-gray-600 hover:text-white text-xs sm:text-sm font-medium"
                >
                  <svg className="w-4 h-4 sm:w-5 sm:h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M16 7a4 4 0 11-8 0 4 4 0 018 0zM12 14a7 7 0 00-7 7h14a7 7 0 00-7-7z" />
                  </svg>
                  <span className="sr-only sm:hidden">User menu</span>
                  <span className="hidden sm:inline">{user.display_name || user.username}</span>
                  <svg className="hidden sm:block w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M19 9l-7 7-7-7" />
                  </svg>
                </button>

                {userMenuOpen && (
                  <div className="absolute right-0 mt-2 w-48 bg-white dark:bg-gray-800 rounded-lg shadow-lg border border-gray-200 dark:border-gray-700 z-50">
                    <div className="px-4 py-3 border-b border-gray-200 dark:border-gray-700">
                      <p className="text-sm font-medium text-gray-900 dark:text-white">
                        {user.display_name || user.username}
                      </p>
                      {user.email && (
                        <p className="text-xs text-gray-500 dark:text-gray-400 truncate">
                          {user.email}
                        </p>
                      )}
                      {user.is_admin && (
                        <span className="inline-block mt-1 px-2 py-0.5 text-xs bg-blue-100 dark:bg-blue-900 text-blue-800 dark:text-blue-200 rounded">
                          Admin
                        </span>
                      )}
                    </div>
                    <div className="py-1">
                      <button
                        onClick={handleLogout}
                        className="w-full text-left px-4 py-2 text-sm text-gray-700 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-700"
                      >
                        Sign out
                      </button>
                    </div>
                    <div className="px-4 py-2 border-t border-gray-200 dark:border-gray-700">
                      <span className="text-xs text-gray-400 dark:text-gray-500">DNSMon v{APP_VERSION}</span>
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      </div>
      {navMenuOpen && (
        <div id="mobile-nav-menu" ref={navPanelRef} className="lg:hidden border-t border-gray-700 px-2 py-2 space-y-1">
          {navItems.map((item) => (
            <Link
              key={item.path}
              to={item.path}
              onClick={() => setOpenMenu(null)}
              aria-current={isCurrent(item.path) ? 'page' : undefined}
              className={`${linkClass(item.path)} block px-3 py-3 rounded-md text-base font-medium`}
            >
              {item.label}
            </Link>
          ))}
        </div>
      )}
    </nav>
  );
}

function AppLayout() {
  const location = useLocation();
  const [darkMode, setDarkMode] = useState(() => {
    const saved = localStorage.getItem('darkMode');
    return saved !== null ? JSON.parse(saved) : true;
  });

  useEffect(() => {
    if (darkMode) {
      document.documentElement.classList.add('dark');
    } else {
      document.documentElement.classList.remove('dark');
    }
    localStorage.setItem('darkMode', JSON.stringify(darkMode));
  }, [darkMode]);

  const toggleDarkMode = () => {
    setDarkMode(!darkMode);
  };

  return (
    <div className="min-h-screen bg-gray-100 dark:bg-gray-900">
      <UpdateBanner />
      <Navigation darkMode={darkMode} toggleDarkMode={toggleDarkMode} />
      <main className="max-w-[1400px] mx-auto py-4 px-4 sm:py-6 sm:px-6 lg:px-8">
        <Routes>
          <Route path="/" element={<ProtectedRoute><HomeRoute /></ProtectedRoute>} />
          {/* Keyed per navigation: these pages read ?client/from/to once at mount and never write
              state back to the URL, so following a client link — even to the URL already shown —
              must remount them. */}
          <Route path="/search" element={<ProtectedRoute><Search key={location.key} /></ProtectedRoute>} />
          <Route path="/statistics" element={<ProtectedRoute><Statistics key={location.key} /></ProtectedRoute>} />
          <Route path="/context" element={<ProtectedRoute><Context /></ProtectedRoute>} />
          <Route path="/pdns" element={<ProtectedRoute><Pdns /></ProtectedRoute>} />
          <Route path="/insights" element={<ProtectedRoute><Insights /></ProtectedRoute>} />
          <Route path="/lists" element={<ProtectedRoute requireAdmin><Lists /></ProtectedRoute>} />
          <Route path="/alerts" element={<ProtectedRoute requireAdmin><AlertRules /></ProtectedRoute>} />
          <Route path="/settings" element={<ProtectedRoute requireAdmin><Settings /></ProtectedRoute>} />
        </Routes>
      </main>
    </div>
  );
}

/** Where `/` should send the user instead of the Dashboard, or null to stay. Never returns a `/` path,
 *  so HomeRoute can't redirect to itself. */
function resolveHomeRedirect(path: string): string | null {
  const url = new URL(path, window.location.origin);
  // `/?client=<ip>` is the short link external dashboards (netdash) use for a client.
  if (url.pathname === '/') {
    return url.searchParams.has('client') ? `/statistics${url.search}` : null;
  }
  return `${url.pathname}${url.search}`;
}

function HomeRoute() {
  const location = useLocation();
  const [parkedPath] = useState(takePostLoginPath);
  const target = resolveHomeRedirect(parkedPath ?? `${location.pathname}${location.search}`);
  return target ? <Navigate to={target} replace /> : <Dashboard />;
}

function App() {
  return (
    <Router>
      <AuthProvider>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route path="/setup" element={<Setup />} />
          <Route path="/*" element={<AppLayout />} />
        </Routes>
      </AuthProvider>
    </Router>
  );
}

export default App;
