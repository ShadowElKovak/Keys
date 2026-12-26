import { Routes, Route, NavLink, Link, useLocation } from 'react-router-dom';
import { useEffect } from 'react';
import Home from './pages/Home.jsx';
import Docs from './pages/Docs.jsx';
import Admin from './pages/Admin.jsx';
import { IconShield, IconArrow } from './components/Icons.jsx';

function ScrollToTop() {
  const { pathname } = useLocation();
  useEffect(() => {
    window.scrollTo({ top: 0, behavior: 'instant' in window ? 'instant' : 'auto' });
  }, [pathname]);
  return null;
}

function Header() {
  return (
    <header className="site-header">
      <div className="container site-header__inner">
        <Link to="/" className="brand" aria-label="Kovak Key System — início">
          <span className="brand__mark">
            <IconShield width={22} height={22} />
          </span>
          <span className="brand__text">
            <strong>Kovak</strong>
            <span>Key System</span>
          </span>
        </Link>

        <nav className="site-nav" aria-label="Navegação principal">
          <NavLink to="/" end className={({ isActive }) => `site-nav__link ${isActive ? 'is-active' : ''}`}>
            Início
          </NavLink>
          <NavLink to="/docs" className={({ isActive }) => `site-nav__link ${isActive ? 'is-active' : ''}`}>
            Documentação
          </NavLink>
          <NavLink to="/admin" className={({ isActive }) => `btn btn--ghost btn--sm ${isActive ? 'is-active' : ''}`}>
            Painel Admin
          </NavLink>
        </nav>
      </div>
    </header>
  );
}

function Footer() {
  return (
    <footer className="site-footer">
      <div className="container site-footer__inner">
        <div className="site-footer__brand">
          <span className="brand__mark brand__mark--sm">
            <IconShield width={18} height={18} />
          </span>
          <div>
            <strong>Kovak Key System</strong>
            <p>Autenticação de keys com verificação server-side, hash SHA-256 e validade de 24 horas.</p>
          </div>
        </div>
        <div className="site-footer__links">
          <Link to="/">GET KEY</Link>
          <Link to="/docs">Documentação da API</Link>
          <Link to="/admin">Painel administrativo</Link>
        </div>
      </div>
      <div className="container site-footer__bottom">
        <span>© {new Date().getFullYear()} Kovak Key System. Todos os direitos reservados.</span>
        <span className="mono">POST /api/verify</span>
      </div>
    </footer>
  );
}

function NotFound() {
  return (
    <main className="container page page--center">
      <div className="card notfound">
        <span className="eyebrow">Erro 404</span>
        <h1>Página não encontrada</h1>
        <p className="muted">O endereço acessado não existe no Kovak Key System.</p>
        <Link to="/" className="btn btn--primary">
          Voltar ao início <IconArrow width={16} height={16} />
        </Link>
      </div>
    </main>
  );
}

export default function App() {
  return (
    <div className="app-shell">
      <div className="bg-aurora" aria-hidden="true">
        <span className="bg-aurora__blob bg-aurora__blob--1" />
        <span className="bg-aurora__blob bg-aurora__blob--2" />
        <span className="bg-aurora__blob bg-aurora__blob--3" />
      </div>
      <div className="bg-grid" aria-hidden="true" />

      <ScrollToTop />
      <Header />

      <Routes>
        <Route path="/" element={<Home />} />
        <Route path="/docs" element={<Docs />} />
        <Route path="/admin" element={<Admin />} />
        <Route path="*" element={<NotFound />} />
      </Routes>

      <Footer />
    </div>
  );
}
