import { Shell, Topbar } from './components/Shell';
import { Button, Empty, Spinner } from './components/ui';
import { useI18n } from './i18n';
import { useApp } from './lib/app';
import { useRoute } from './lib/router';
import { useTheme } from './lib/theme';
import { ActivityPage } from './pages/ActivityPage';
import { AccountPage, SettingsPage, UsersPage } from './pages/AdminPages';
import { LoginPage, SetupPage, UnsealPage } from './pages/AuthPages';
import { BlocklistPage } from './pages/BlocklistPage';
import { ConnectionsPage } from './pages/connections/ConnectionsPage';
import { OverviewPage } from './pages/OverviewPage';
import { ProjectSettingsPage } from './pages/ProjectSettingsPage';
import { SecretsPage } from './pages/SecretsPage';
import { TokensPage } from './pages/TokensPage';

export function App() {
  const { status, session, projects, refreshProjects } = useApp();
  const [theme, setTheme] = useTheme();
  const route = useRoute();
  const { t } = useI18n();

  if (!status) {
    return (
      <div className="auth">
        <Spinner />
      </div>
    );
  }
  if (status.sealed && status.initialized) return <UnsealPage />;
  if (status.needsSetup) return <SetupPage />;
  if (!session) return <LoginPage />;

  let page: React.ReactNode;
  if (route.name === 'project') {
    const project = projects.find((p) => p.slug === route.slug);
    if (!project) {
      page = (
        <>
          <Topbar title={t('nav.project')} onRefresh={refreshProjects} />
          <Empty title={t('project.notFound')} text={route.slug} action={<Button onClick={() => (window.location.hash = '#/')}>{t('nav.overview')}</Button>} />
        </>
      );
    } else {
      switch (route.tab) {
        case 'secrets':
          page = <SecretsPage key={project.id} project={project} />;
          break;
        case 'tokens':
          page = <TokensPage key={project.id} project={project} />;
          break;
        case 'activity':
          page = <ActivityPage key={project.id} project={project} />;
          break;
        case 'blocked':
          page = <BlocklistPage key={project.id} project={project} />;
          break;
        case 'settings':
          page = <ProjectSettingsPage key={project.id} project={project} />;
          break;
        default:
          page = <ConnectionsPage key={project.id} project={project} />;
      }
    }
  } else if (route.name === 'activity') page = <ActivityPage />;
  else if (route.name === 'users' && session.user.role === 'owner') page = <UsersPage />;
  else if (route.name === 'account') page = <AccountPage />;
  else if (route.name === 'settings') page = <SettingsPage theme={theme} setTheme={setTheme} />;
  else page = <OverviewPage />;

  // First run: nudge towards creating a project.
  if (route.name === 'overview' && projects.length === 0) {
    page = (
      <>
        <Topbar title={t('nav.overview')} onRefresh={refreshProjects} />
        <Empty title={t('onboarding.title')} text={t('onboarding.text')} />
      </>
    );
  }

  return (
    <Shell route={route}>
      {page}
    </Shell>
  );
}
