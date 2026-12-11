import { FULL_ACCESS_RULES, HTTP_METHODS, type HttpRule } from './services/connections.js';

/**
 * Starter configurations shown in the "New connection" dialog. HTTP templates allow the
 * whole API (every method, every path), so the credential's own permissions are the
 * main limit, but they also carry deny rules for the endpoints that would let an agent
 * escape Keynest: creating credentials (personal access tokens, API keys, SSH/deploy
 * keys, OAuth clients, runner tokens), granting access to other accounts, and webhooks
 * that keep sending data elsewhere. Without them an agent could mint a credential of
 * its own, which would keep working after its Keynest token is revoked.
 */
export interface ConnectionTemplate {
  id: string;
  name: string;
  category: 'HTTP API' | 'MCP server';
  description: string;
  kind: 'http' | 'mcp';
  slug: string;
  url: string;
  urlHint?: string;
  /** Templates of one product share a family; URL detection picks the right member. */
  family?: string;
  secrets: Array<{ name: string; type: string; description: string }>;
  config: Record<string, unknown>;
}

const defaults = { allowPrivateNetwork: false, timeoutMs: 30_000, maxResponseBytes: 20 * 1024 * 1024 };

const WRITE = ['POST', 'PUT', 'PATCH', 'DELETE'] as const;
const ALL = HTTP_METHODS;

function deny(methods: readonly HttpRule['methods'][number][], ...paths: string[]): HttpRule[] {
  return paths.map((path) => ({ methods: [...methods], path, deny: true }));
}

/** Every method on every path, minus the given deny rules. */
function fullAccessExcept(...denied: HttpRule[][]): { rules: HttpRule[] } {
  return { rules: [...structuredClone(FULL_ACCESS_RULES), ...denied.flat()] };
}

const GITHUB_DENY = [
  // Credentials: SSH, GPG and deploy keys, OAuth authorizations, self-hosted runner tokens, Actions secrets.
  deny(ALL, '/user/keys/**', '/user/gpg_keys/**', '/user/ssh_signing_keys/**', '/repos/*/*/keys/**', '/authorizations/**', '/applications/**'),
  deny(ALL, '/repos/*/*/actions/runners/**', '/orgs/*/actions/runners/**', '/repos/*/*/actions/secrets/**', '/orgs/*/actions/secrets/**'),
  // Granting access to other accounts, account e-mail (password reset), webhooks.
  deny(WRITE, '/repos/*/*/collaborators/**', '/repos/*/*/invitations/**', '/orgs/*/members/**', '/orgs/*/memberships/**', '/orgs/*/invitations/**'),
  deny(WRITE, '/orgs/*/outside_collaborators/**', '/user/emails/**', '/repos/*/*/hooks/**', '/orgs/*/hooks/**'),
];

/** GitHub Enterprise Server adds the site admin API: creating users, impersonation tokens, pre-receive hooks. */
const GITHUB_ENTERPRISE_DENY = [...GITHUB_DENY, deny(ALL, '/admin/**')];

/**
 * GitLab REST API v4 (GitLab.com and self-managed). Paths are relative to the connection
 * URL, which ends in /api/v4; GraphQL (/api/graphql) lies outside it and is unreachable.
 */
const GITLAB_DENY = [
  // Credentials: personal, impersonation, project/group access and deploy tokens, SSH/GPG and deploy keys.
  deny(ALL, '/personal_access_tokens/**', '/user/personal_access_tokens/**', '/users/*/personal_access_tokens/**', '/users/*/impersonation_tokens/**'),
  deny(ALL, '/projects/*/access_tokens/**', '/groups/*/access_tokens/**', '/projects/*/deploy_tokens/**', '/groups/*/deploy_tokens/**', '/deploy_tokens/**'),
  deny(ALL, '/user/keys/**', '/user/gpg_keys/**', '/users/*/keys/**', '/users/*/gpg_keys/**', '/deploy_keys/**', '/projects/*/deploy_keys/**'),
  // Runner and pipeline trigger tokens, CI/CD variables (secrets), OAuth applications, service accounts.
  deny(ALL, '/runners/**', '/user/runners/**', '/projects/*/runners/**', '/groups/*/runners/**', '/projects/*/triggers/**'),
  deny(ALL, '/projects/*/variables/**', '/groups/*/variables/**', '/admin/ci/variables/**', '/applications/**', '/service_accounts/**', '/groups/*/service_accounts/**'),
  // Granting access to other accounts or projects, creating or changing users, account e-mail (password reset).
  deny(WRITE, '/projects/*/members/**', '/groups/*/members/**', '/projects/*/invitations/**', '/groups/*/invitations/**', '/projects/*/share/**', '/groups/*/share/**'),
  deny(WRITE, '/groups/*/ldap_group_links/**', '/groups/*/saml_group_links/**', '/projects/*/job_token_scope/**', '/users/**', '/user/emails/**'),
  // Webhooks, integrations and push mirrors keep sending data after the agent's token is revoked.
  deny(WRITE, '/projects/*/hooks/**', '/groups/*/hooks/**', '/hooks/**', '/projects/*/integrations/**', '/groups/*/integrations/**', '/projects/*/remote_mirrors/**'),
];

/** Jira and Confluence (Cloud and Server/Data Center). Paths are relative to the connection URL. */
const ATLASSIAN_DENY = [
  // Personal access tokens, OAuth 2.0 clients and application links (Data Center).
  deny(ALL, '/rest/pat/**', '/rest/oauth2/**', '/rest/applinks/**'),
  // Webhooks keep sending data after the agent's token is revoked.
  deny(WRITE, '/rest/webhooks/**', '/rest/api/*/webhook/**'),
];

const JIRA_DENY = [
  ...ATLASSIAN_DENY,
  // Creating users (with a password), changing the account's own e-mail or password, group membership.
  deny(WRITE, '/rest/api/*/user/**', '/rest/api/*/myself/**', '/rest/api/*/group/**'),
];

const CONFLUENCE_DENY = [...ATLASSIAN_DENY, deny(WRITE, '/rest/api/admin/**', '/rest/api/group/**')];

/**
 * Vercel REST API (https://api.vercel.com). Endpoint versions differ per route
 * (/v1, /v2, /v3, /v9, /v10, ...), so the first segment is a wildcard.
 */
const VERCEL_DENY = [
  // Credentials: account tokens, Edge Config / Global Config read tokens, project OIDC tokens,
  // SSO and connector token exchanges, marketplace credential rotation, API keys.
  deny(ALL, '/*/user/tokens/**', '/*/edge-config/*/token/**', '/*/edge-config/*/tokens/**', '/*/global-config/*/token/**', '/*/global-config/*/tokens/**'),
  deny(ALL, '/*/projects/*/token/**', '/*/integrations/sso/**', '/*/installations/*/credentials/**', '/*/connect/token/**', '/api-keys/**', '/*/api-keys/**'),
  // Environment variables: reading them returns other services' secrets in plain text.
  deny(ALL, '/*/projects/*/env/**', '/*/env/**'),
  // Deployment protection bypass secrets let anyone holding them past Vercel Authentication.
  deny(WRITE, '/*/projects/*/protection-bypass/**', '/aliases/*/protection-bypass/**', '/*/aliases/*/protection-bypass/**'),
  // Granting access to other accounts: team and project members, access requests, access groups.
  deny(WRITE, '/*/teams/*/members/**', '/*/teams/*/request/**', '/*/access-groups/**', '/*/projects/*/members/**'),
  // Webhooks, log drains, deploy hooks and integrations keep sending data after the agent's token is revoked.
  deny(WRITE, '/*/webhooks/**', '/*/drains/**', '/*/log-drains/**', '/*/projects/*/deploy-hooks/**', '/*/integrations/**'),
];

/**
 * Cloudflare API v4. Paths are relative to https://api.cloudflare.com/client/v4.
 * Token verify (GET …/tokens/verify) and token metadata stay readable; listing,
 * creating, changing or rolling tokens is denied.
 */
const CLOUDFLARE_DENY = [
  // API tokens (user and account owned): list/create on the collection, every write below it.
  deny(ALL, '/user/tokens', '/accounts/*/tokens'),
  deny(WRITE, '/user/tokens/**', '/accounts/*/tokens/**'),
  // Other credentials: Access service tokens, tunnel and WARP connector tokens, R2 temporary credentials.
  deny(ALL, '/accounts/*/access/service_tokens/**', '/accounts/*/cfd_tunnel/*/token/**', '/accounts/*/warp_connector/*/token/**', '/accounts/*/r2/temp-access-credentials/**'),
  // Granting access to other accounts: members, Zero Trust Access apps/policies/identity providers, address map sharing, the account's own profile.
  deny(WRITE, '/accounts/*/members/**', '/accounts/*/access/**', '/zones/*/access/**', '/accounts/*/addressing/address_maps/*/accounts/**', '/user'),
  // Logpush jobs and notification destinations keep sending data after the agent's token is revoked.
  deny(WRITE, '/accounts/*/logpush/**', '/zones/*/logpush/**', '/accounts/*/alerting/**'),
];

/** Netlify API. Paths are relative to https://api.netlify.com/api/v1. */
const NETLIFY_DENY = [
  // Credentials: OAuth tickets (exchanged for an access token), deploy keys, AI Gateway tokens.
  deny(ALL, '/oauth/**', '/deploy_keys/**', '/accounts/*/ai-gateway/token/**'),
  // Environment variables: reading them returns other services' secrets in plain text.
  deny(ALL, '/accounts/*/env/**', '/sites/*/env/**'),
  // Granting access to other accounts (team members), moving a DNS zone to another team.
  deny(WRITE, '/*/members/**', '/dns_zones/*/transfer/**'),
  // Notification hooks and build hooks keep sending data or accepting triggers after the agent's token is revoked.
  deny(WRITE, '/hooks/**', '/sites/*/build_hooks/**'),
];

/** Supabase Management API. Paths are relative to https://api.supabase.com. */
const SUPABASE_DENY = [
  // Credentials: project API keys (reveal returns the secret/service_role keys), Edge Function secrets,
  // OAuth token exchange, CLI login roles, just-in-time database access.
  deny(ALL, '/v1/projects/*/api-keys/**', '/v1/projects/*/secrets/**', '/v1/oauth/**', '/v1/projects/*/cli/login-role/**', '/v1/projects/*/jit-access/**'),
  // Auth configuration: JWT signing keys, third-party auth, SMTP and OAuth provider settings.
  deny(ALL, '/v1/projects/*/config/auth/**'),
  // Granting access to other accounts: organization members and invitations.
  deny(WRITE, '/*/organizations/*/members/**', '/*/organizations/*/invitations/**'),
  // Opening the database to the internet: network restrictions and bans, SSL enforcement.
  deny(WRITE, '/v1/projects/*/network-restrictions/**', '/v1/projects/*/network-bans/**', '/v1/projects/*/ssl-enforcement/**'),
  // Webhooks keep sending data after the agent's token is revoked.
  deny(WRITE, '/v1/projects/*/database/webhooks/**', '/*/projects/*/webhooks/**'),
];

/** OpenAI admin endpoints: admin API keys, project API keys, service accounts. */
const OPENAI_DENY = [deny(ALL, '/organization/**')];

export const TEMPLATES: ConnectionTemplate[] = [
  {
    id: 'github-rest',
    name: 'GitHub REST API',
    category: 'HTTP API',
    description:
      'GitHub.com (and GitHub Enterprise Cloud). Full REST API access (every method), limited by what the token itself may do. Creating keys or tokens, adding collaborators and webhooks are denied.',
    kind: 'http',
    slug: 'github',
    url: 'https://api.github.com',
    urlHint: 'GitHub.com: https://api.github.com. Enterprise Cloud with data residency: https://api.SUBDOMAIN.ghe.com',
    family: 'github',
    secrets: [{ name: 'GITHUB_TOKEN', type: 'token', description: 'Fine-grained personal access token' }],
    config: {
      auth: { type: 'bearer', secret: 'GITHUB_TOKEN' },
      policy: fullAccessExcept(...GITHUB_DENY),
      settings: { ...defaults, testPath: '/user' },
    },
  },
  {
    id: 'github-enterprise',
    name: 'GitHub Enterprise Server REST API',
    category: 'HTTP API',
    description:
      'Self-hosted GitHub Enterprise Server. Personal access token (Bearer). Full REST API access (every method), limited by what the token itself may do. Creating keys or tokens, adding collaborators, webhooks and the site admin API are denied.',
    kind: 'http',
    slug: 'github',
    url: 'https://github.example.com/api/v3',
    urlHint: 'Your GitHub Enterprise Server URL followed by /api/v3',
    family: 'github',
    secrets: [{ name: 'GHE_TOKEN', type: 'token', description: 'Personal access token (Settings → Developer settings → Personal access tokens)' }],
    config: {
      auth: { type: 'bearer', secret: 'GHE_TOKEN' },
      policy: fullAccessExcept(...GITHUB_ENTERPRISE_DENY),
      settings: { ...defaults, testPath: '/user' },
    },
  },
  {
    id: 'github-mcp',
    name: 'GitHub MCP server (remote)',
    category: 'MCP server',
    description: "GitHub's hosted MCP server (GitHub.com and Enterprise Cloud; not Enterprise Server). Discover its tools after saving, then allow only the ones you need.",
    kind: 'mcp',
    slug: 'github-mcp',
    url: 'https://api.githubcopilot.com/mcp/',
    urlHint: 'Enterprise Cloud with data residency: https://copilot-api.SUBDOMAIN.ghe.com/mcp',
    secrets: [{ name: 'GITHUB_TOKEN', type: 'token', description: 'Fine-grained personal access token' }],
    config: { auth: { type: 'bearer', secret: 'GITHUB_TOKEN' }, transport: 'streamable-http', policy: { allowAllTools: false, tools: [] }, settings: defaults },
  },
  {
    id: 'gitlab-cloud',
    name: 'GitLab.com REST API',
    category: 'HTTP API',
    description:
      'GitLab.com (SaaS). Personal, project or group access token (Bearer). Full REST API v4 access (every method), limited by what the token itself may do. Address projects and groups by numeric ID: encoded paths such as group%2Fproject are rejected. Creating tokens or keys, CI/CD variables, adding members, webhooks and mirrors are denied.',
    kind: 'http',
    slug: 'gitlab',
    url: 'https://gitlab.com/api/v4',
    family: 'gitlab',
    secrets: [{ name: 'GITLAB_TOKEN', type: 'token', description: 'Personal access token with the api scope (or read_api, plus read_repository / write_repository for Git)' }],
    config: {
      auth: { type: 'bearer', secret: 'GITLAB_TOKEN' },
      policy: fullAccessExcept(...GITLAB_DENY),
      settings: { ...defaults, testPath: '/user' },
    },
  },
  {
    id: 'gitlab-self-managed',
    name: 'GitLab Self-Managed REST API',
    category: 'HTTP API',
    description:
      'Self-hosted GitLab (CE/EE) or GitLab Dedicated. Personal, project or group access token (Bearer). Full REST API v4 access (every method), limited by what the token itself may do. Address projects and groups by numeric ID: encoded paths such as group%2Fproject are rejected. Creating tokens or keys, CI/CD variables, adding members, webhooks and mirrors are denied.',
    kind: 'http',
    slug: 'gitlab',
    url: 'https://gitlab.example.com/api/v4',
    urlHint: 'Your GitLab URL (with its relative path, if any) followed by /api/v4',
    family: 'gitlab',
    secrets: [{ name: 'GITLAB_TOKEN', type: 'token', description: 'Personal access token with the api scope (or read_api, plus read_repository / write_repository for Git)' }],
    config: {
      auth: { type: 'bearer', secret: 'GITLAB_TOKEN' },
      policy: fullAccessExcept(...GITLAB_DENY),
      settings: { ...defaults, testPath: '/user' },
    },
  },
  {
    id: 'gitlab-mcp',
    name: 'GitLab MCP server',
    category: 'MCP server',
    description: "GitLab's built-in MCP server (GitLab 18.6 or later, GitLab.com or self-managed). Sign in with your GitLab account; the client registers itself and access follows your GitLab permissions.",
    kind: 'mcp',
    slug: 'gitlab-mcp',
    url: 'https://gitlab.com/api/v4/mcp',
    urlHint: 'Self-managed: https://gitlab.example.com/api/v4/mcp',
    secrets: [],
    config: { auth: { type: 'oauth2_authorization_code', scope: 'mcp', clientAuth: 'basic' }, transport: 'streamable-http', policy: { allowAllTools: false, tools: [] }, settings: defaults },
  },
  {
    id: 'jira-cloud',
    name: 'Jira Cloud REST API',
    category: 'HTTP API',
    description: 'Jira Cloud (*.atlassian.net). Email + API token (Basic auth). Full API access (every method), limited by what the token itself may do. Creating tokens or users, password changes and webhooks are denied.',
    kind: 'http',
    slug: 'jira',
    url: 'https://your-domain.atlassian.net',
    urlHint: 'Replace your-domain with your Atlassian site',
    family: 'jira',
    secrets: [
      { name: 'JIRA_EMAIL', type: 'other', description: 'Atlassian account email' },
      { name: 'JIRA_API_TOKEN', type: 'api_key', description: 'API token from id.atlassian.com' },
    ],
    config: {
      auth: { type: 'basic', username: '{{secret.JIRA_EMAIL}}', password: '{{secret.JIRA_API_TOKEN}}' },
      policy: fullAccessExcept(...JIRA_DENY),
      settings: { ...defaults, testPath: '/rest/api/3/myself' },
    },
  },
  {
    id: 'jira-server',
    name: 'Jira Server / Data Center REST API',
    category: 'HTTP API',
    description: 'Self-hosted Jira (Server or Data Center). Personal access token (Bearer). Full API access (every method), limited by what the token itself may do. Creating tokens or users, password changes and webhooks are denied.',
    kind: 'http',
    slug: 'jira',
    url: 'https://jira.example.com',
    urlHint: 'Your Jira base URL, without /rest',
    family: 'jira',
    secrets: [{ name: 'JIRA_PAT', type: 'token', description: 'Personal access token (Jira profile → Personal Access Tokens)' }],
    config: {
      auth: { type: 'bearer', secret: 'JIRA_PAT' },
      policy: fullAccessExcept(...JIRA_DENY),
      settings: { ...defaults, testPath: '/rest/api/2/myself' },
    },
  },
  {
    id: 'confluence-cloud',
    name: 'Confluence Cloud REST API',
    category: 'HTTP API',
    description:
      'Confluence Cloud (*.atlassian.net/wiki). Email + API token (Basic auth). Full API access (every method), limited by what the token itself may do. Creating tokens or users, password changes and webhooks are denied.',
    kind: 'http',
    slug: 'confluence',
    url: 'https://your-domain.atlassian.net/wiki',
    urlHint: 'Replace your-domain with your Atlassian site; keep /wiki',
    family: 'confluence',
    secrets: [
      { name: 'CONFLUENCE_EMAIL', type: 'other', description: 'Atlassian account email' },
      { name: 'CONFLUENCE_API_TOKEN', type: 'api_key', description: 'API token from id.atlassian.com' },
    ],
    config: {
      auth: { type: 'basic', username: '{{secret.CONFLUENCE_EMAIL}}', password: '{{secret.CONFLUENCE_API_TOKEN}}' },
      policy: fullAccessExcept(...CONFLUENCE_DENY),
      settings: { ...defaults, testPath: '/rest/api/user/current' },
    },
  },
  {
    id: 'confluence-server',
    name: 'Confluence Server / Data Center REST API',
    category: 'HTTP API',
    description:
      'Self-hosted Confluence (Server or Data Center). Personal access token (Bearer). Full API access (every method), limited by what the token itself may do. Creating tokens or users, password changes and webhooks are denied.',
    kind: 'http',
    slug: 'confluence',
    url: 'https://confluence.example.com',
    urlHint: 'Your Confluence base URL (with its context path, e.g. /confluence), without /rest',
    family: 'confluence',
    secrets: [{ name: 'CONFLUENCE_PAT', type: 'token', description: 'Personal access token (Confluence profile → Personal Access Tokens)' }],
    config: {
      auth: { type: 'bearer', secret: 'CONFLUENCE_PAT' },
      policy: fullAccessExcept(...CONFLUENCE_DENY),
      settings: { ...defaults, testPath: '/rest/api/user/current' },
    },
  },
  {
    id: 'plane',
    name: 'Plane REST API',
    category: 'HTTP API',
    description:
      'Plane Cloud or self-hosted Plane. API key in the X-API-Key header. The whole public API (/api/v1, every method), limited by what the token itself may do.',
    kind: 'http',
    slug: 'plane',
    url: 'https://api.plane.so',
    urlHint: 'Plane Cloud: https://api.plane.so. Self-hosted: your Plane URL, without /api',
    secrets: [{ name: 'PLANE_API_KEY', type: 'api_key', description: 'Personal access token (Plane → Profile settings → Personal access tokens)' }],
    config: {
      auth: { type: 'custom', headers: [{ name: 'X-API-Key', value: '{{secret.PLANE_API_KEY}}' }], query: [] },
      policy: { rules: [{ methods: [...ALL], path: '/api/v1/**' }] },
      settings: { ...defaults, testPath: '/api/v1/users/me/' },
    },
  },
  {
    id: 'slack-web',
    name: 'Slack Web API',
    category: 'HTTP API',
    description: 'Bot token. Full Web API access (every method), limited only by the bot token scopes.',
    kind: 'http',
    slug: 'slack',
    url: 'https://slack.com/api',
    secrets: [{ name: 'SLACK_BOT_TOKEN', type: 'token', description: 'Bot User OAuth Token (xoxb-…)' }],
    config: {
      auth: { type: 'bearer', secret: 'SLACK_BOT_TOKEN' },
      policy: fullAccessExcept(),
      settings: defaults,
    },
  },
  {
    id: 'openai',
    name: 'OpenAI API',
    category: 'HTTP API',
    description: 'Full API access: responses, chat completions, embeddings, models and the rest. Organization admin endpoints (API keys, service accounts) are denied.',
    kind: 'http',
    slug: 'openai',
    url: 'https://api.openai.com/v1',
    secrets: [{ name: 'OPENAI_API_KEY', type: 'api_key', description: 'Project API key' }],
    config: {
      auth: { type: 'bearer', secret: 'OPENAI_API_KEY' },
      policy: fullAccessExcept(...OPENAI_DENY),
      settings: { ...defaults, testPath: '/models' },
    },
  },
  {
    id: 'vercel-rest',
    name: 'Vercel REST API',
    category: 'HTTP API',
    description:
      'Vercel account or team. Access token (Bearer); add ?teamId=… to requests for team resources. Full REST API access (every method), limited by the token scope. Creating tokens, reading environment variables, adding members, webhooks, log drains and protection bypass secrets are denied.',
    kind: 'http',
    slug: 'vercel',
    url: 'https://api.vercel.com',
    secrets: [{ name: 'VERCEL_TOKEN', type: 'token', description: 'Access token (Vercel → Account Settings → Tokens), scoped to one team where possible' }],
    config: {
      auth: { type: 'bearer', secret: 'VERCEL_TOKEN' },
      policy: fullAccessExcept(...VERCEL_DENY),
      settings: { ...defaults, testPath: '/v2/user' },
    },
  },
  {
    id: 'vercel-ai-gateway',
    name: 'Vercel AI Gateway',
    category: 'HTTP API',
    description: 'OpenAI-compatible API in front of many model providers: chat completions, embeddings, models. AI Gateway API key (Bearer).',
    kind: 'http',
    slug: 'vercel-ai-gateway',
    url: 'https://ai-gateway.vercel.sh/v1',
    secrets: [{ name: 'AI_GATEWAY_API_KEY', type: 'api_key', description: 'AI Gateway API key (Vercel → AI Gateway → API Keys)' }],
    config: {
      auth: { type: 'bearer', secret: 'AI_GATEWAY_API_KEY' },
      policy: fullAccessExcept(),
      settings: { ...defaults, timeoutMs: 120_000, testPath: '/models' },
    },
  },
  {
    id: 'cloudflare-rest',
    name: 'Cloudflare API',
    category: 'HTTP API',
    description:
      'Cloudflare API v4 (zones, DNS, Workers, R2, Pages…). API token (Bearer). Full API access (every method), limited by the token permissions. Creating or rolling tokens, adding members, Zero Trust Access changes, tunnel tokens and Logpush jobs are denied.',
    kind: 'http',
    slug: 'cloudflare',
    url: 'https://api.cloudflare.com/client/v4',
    urlHint: 'Test path /user/tokens/verify suits user tokens; for an account-owned token use /accounts/ACCOUNT_ID/tokens/verify',
    secrets: [{ name: 'CLOUDFLARE_API_TOKEN', type: 'token', description: 'API token (Cloudflare → My Profile → API Tokens, or Manage Account → Account API Tokens)' }],
    config: {
      auth: { type: 'bearer', secret: 'CLOUDFLARE_API_TOKEN' },
      policy: fullAccessExcept(...CLOUDFLARE_DENY),
      settings: { ...defaults, testPath: '/user/tokens/verify' },
    },
  },
  {
    id: 'netlify-rest',
    name: 'Netlify API',
    category: 'HTTP API',
    description:
      'Netlify sites, deploys, DNS, forms. Personal access token (Bearer). Full API access (every method), limited by what the token itself may do. OAuth tickets, deploy keys, environment variables, adding team members, notification and build hooks are denied.',
    kind: 'http',
    slug: 'netlify',
    url: 'https://api.netlify.com/api/v1',
    secrets: [{ name: 'NETLIFY_TOKEN', type: 'token', description: 'Personal access token (Netlify → User settings → Applications → Personal access tokens)' }],
    config: {
      auth: { type: 'bearer', secret: 'NETLIFY_TOKEN' },
      policy: fullAccessExcept(...NETLIFY_DENY),
      settings: { ...defaults, testPath: '/user' },
    },
  },
  {
    id: 'supabase-management',
    name: 'Supabase Management API',
    category: 'HTTP API',
    description:
      'Supabase projects, branches, migrations, SQL queries, Edge Functions, storage settings. Personal access token (Bearer). Full API access (every method), limited by the token permissions. API keys, Edge Function secrets, auth configuration, OAuth, adding members, network restrictions and webhooks are denied.',
    kind: 'http',
    slug: 'supabase',
    url: 'https://api.supabase.com',
    secrets: [{ name: 'SUPABASE_ACCESS_TOKEN', type: 'token', description: 'Personal access token sbp_… (Supabase Dashboard → Account → Access Tokens)' }],
    config: {
      auth: { type: 'bearer', secret: 'SUPABASE_ACCESS_TOKEN' },
      policy: fullAccessExcept(...SUPABASE_DENY),
      settings: { ...defaults, testPath: '/v1/profile' },
    },
  },
  {
    id: 'supabase-data',
    name: 'Supabase project Data API',
    category: 'HTTP API',
    description:
      "One Supabase project's own APIs: REST (PostgREST), GraphQL, Storage, Edge Functions and Auth, with a secret key in the apikey header. The secret key bypasses Row Level Security. Writes to the Auth admin API (creating users, sign-in links) are denied.",
    kind: 'http',
    slug: 'supabase-data',
    url: 'https://PROJECT_REF.supabase.co',
    urlHint: 'Replace PROJECT_REF with your project reference (Project Settings → General), without /rest/v1',
    secrets: [{ name: 'SUPABASE_SECRET_KEY', type: 'api_key', description: 'Secret key sb_secret_… (Project Settings → API Keys)' }],
    config: {
      auth: { type: 'custom', headers: [{ name: 'apikey', value: '{{secret.SUPABASE_SECRET_KEY}}' }], query: [] },
      policy: {
        rules: [
          ...['/rest/v1/**', '/graphql/v1/**', '/storage/v1/**', '/functions/v1/**', '/auth/v1/**'].map((path) => ({ methods: [...ALL], path })),
          ...deny(WRITE, '/auth/v1/admin/**'),
        ],
      },
      settings: { ...defaults, testPath: '/rest/v1/' },
    },
  },
  {
    id: 'railway-graphql',
    name: 'Railway API (account or workspace token)',
    category: 'HTTP API',
    description:
      'Railway public GraphQL API with an account or workspace token (Bearer). Only POST /graphql/v2 is allowed. Rules cannot tell GraphQL queries apart, so the token itself is the limit: prefer a workspace token, or the project token template.',
    kind: 'http',
    slug: 'railway',
    url: 'https://backboard.railway.com',
    urlHint: 'Agents POST to /graphql/v2. GraphQL answers errors (even "Not Authorized") with HTTP 200, and GET is not supported, so the Test button cannot check the token',
    secrets: [{ name: 'RAILWAY_TOKEN', type: 'token', description: 'Workspace token (railway.com/account/tokens → pick a workspace); an account token reaches every workspace' }],
    config: {
      auth: { type: 'bearer', secret: 'RAILWAY_TOKEN' },
      policy: { rules: [{ methods: ['POST'], path: '/graphql/v2' }] },
      settings: defaults,
    },
  },
  {
    id: 'railway-project',
    name: 'Railway API (project token)',
    category: 'HTTP API',
    description:
      'Railway public GraphQL API with a project token in the Project-Access-Token header: one environment of one project (deployments, services, variables). Only POST /graphql/v2 is allowed.',
    kind: 'http',
    slug: 'railway-project',
    url: 'https://backboard.railway.com',
    urlHint: 'Agents POST to /graphql/v2. Check the token with the query { projectToken { projectId environmentId } }',
    secrets: [{ name: 'RAILWAY_PROJECT_TOKEN', type: 'token', description: 'Project token (Project → Settings → Tokens), scoped to one environment' }],
    config: {
      auth: { type: 'custom', headers: [{ name: 'Project-Access-Token', value: '{{secret.RAILWAY_PROJECT_TOKEN}}' }], query: [] },
      policy: { rules: [{ methods: ['POST'], path: '/graphql/v2' }] },
      settings: defaults,
    },
  },
  {
    id: 'generic-api-key',
    name: 'HTTP API with API-key header',
    category: 'HTTP API',
    description: 'Any REST API that takes a key in a header. Edit the header name; the whole API is allowed by default.',
    kind: 'http',
    slug: 'my-api',
    url: 'https://api.example.com',
    secrets: [{ name: 'API_KEY', type: 'api_key', description: 'API key' }],
    config: {
      auth: { type: 'custom', headers: [{ name: 'X-API-Key', value: '{{secret.API_KEY}}' }], query: [] },
      policy: fullAccessExcept(),
      settings: defaults,
    },
  },
  {
    id: 'generic-oauth2',
    name: 'HTTP API with OAuth2 client credentials',
    category: 'HTTP API',
    description: 'Keynest exchanges the client ID/secret for an access token and refreshes it automatically.',
    kind: 'http',
    slug: 'my-oauth-api',
    url: 'https://api.example.com',
    secrets: [
      { name: 'CLIENT_ID', type: 'client_id', description: 'OAuth2 client ID' },
      { name: 'CLIENT_SECRET', type: 'client_secret', description: 'OAuth2 client secret' },
    ],
    config: {
      auth: {
        type: 'oauth2_client_credentials',
        tokenUrl: 'https://auth.example.com/oauth/token',
        clientId: '{{secret.CLIENT_ID}}',
        clientSecret: '{{secret.CLIENT_SECRET}}',
        scope: '',
        clientAuth: 'basic',
      },
      policy: fullAccessExcept(),
      settings: defaults,
    },
  },
  {
    id: 'generic-mcp',
    name: 'Remote MCP server',
    category: 'MCP server',
    description: 'Any MCP server reachable over Streamable HTTP (or legacy SSE) that accepts a bearer token or API-key header.',
    kind: 'mcp',
    slug: 'my-mcp',
    url: 'https://mcp.example.com/mcp',
    secrets: [{ name: 'MCP_TOKEN', type: 'token', description: 'Token for the MCP server' }],
    config: { auth: { type: 'bearer', secret: 'MCP_TOKEN' }, transport: 'streamable-http', policy: { allowAllTools: false, tools: [] }, settings: defaults },
  },
  {
    id: 'oauth-mcp',
    name: 'Remote MCP server (OAuth sign-in)',
    category: 'MCP server',
    description: 'An MCP server that asks you to sign in (MCP authorization). Endpoints and the client are discovered and registered automatically.',
    kind: 'mcp',
    slug: 'my-mcp',
    url: 'https://mcp.example.com/mcp',
    secrets: [],
    config: { auth: { type: 'oauth2_authorization_code', clientAuth: 'basic' }, transport: 'streamable-http', policy: { allowAllTools: false, tools: [] }, settings: defaults },
  },
  {
    id: 'atlassian-mcp',
    name: 'Atlassian (Jira, Confluence) MCP',
    category: 'MCP server',
    description: 'Atlassian remote MCP server. Sign in with your Atlassian account; access follows your Jira and Confluence permissions.',
    kind: 'mcp',
    slug: 'atlassian',
    url: 'https://mcp.atlassian.com/v1/sse',
    secrets: [],
    config: { auth: { type: 'oauth2_authorization_code', clientAuth: 'basic' }, transport: 'sse', policy: { allowAllTools: false, tools: [] }, settings: defaults },
  },
  {
    id: 'vercel-mcp',
    name: 'Vercel MCP',
    category: 'MCP server',
    description: "Vercel's remote MCP server: projects, deployments, logs and docs. Sign in with your Vercel account; access follows your team permissions. Discover its tools after saving, then allow only the ones you need.",
    kind: 'mcp',
    slug: 'vercel-mcp',
    url: 'https://mcp.vercel.com',
    secrets: [],
    config: { auth: { type: 'oauth2_authorization_code', clientAuth: 'basic' }, transport: 'streamable-http', policy: { allowAllTools: false, tools: [] }, settings: defaults },
  },
  {
    id: 'cloudflare-mcp',
    name: 'Cloudflare MCP',
    category: 'MCP server',
    description:
      "Cloudflare's API MCP server: the whole Cloudflare API through a few tools (Code Mode). Sign in with your Cloudflare account; access follows the permissions you grant. Discover its tools after saving, then allow only the ones you need.",
    kind: 'mcp',
    slug: 'cloudflare-mcp',
    url: 'https://mcp.cloudflare.com/mcp',
    urlHint: 'Product servers: https://docs.mcp.cloudflare.com/mcp, https://containers.mcp.cloudflare.com/mcp, https://browser.mcp.cloudflare.com/mcp',
    secrets: [],
    config: { auth: { type: 'oauth2_authorization_code', clientAuth: 'basic' }, transport: 'streamable-http', policy: { allowAllTools: false, tools: [] }, settings: defaults },
  },
  {
    id: 'netlify-mcp',
    name: 'Netlify MCP',
    category: 'MCP server',
    description: "Netlify's remote MCP server: create and deploy projects, manage sites, forms and extensions. Sign in with your Netlify account. Discover its tools after saving, then allow only the ones you need.",
    kind: 'mcp',
    slug: 'netlify-mcp',
    url: 'https://mcp.netlify.com/mcp',
    secrets: [],
    config: { auth: { type: 'oauth2_authorization_code', clientAuth: 'basic' }, transport: 'streamable-http', policy: { allowAllTools: false, tools: [] }, settings: defaults },
  },
  {
    id: 'supabase-mcp',
    name: 'Supabase MCP',
    category: 'MCP server',
    description:
      "Supabase's remote MCP server: tables, SQL, migrations, logs, Edge Functions, docs. Sign in with your Supabase account. Add ?project_ref=…&read_only=true to the URL to limit it to one project, read-only. Discover its tools after saving, then allow only the ones you need.",
    kind: 'mcp',
    slug: 'supabase-mcp',
    url: 'https://mcp.supabase.com/mcp',
    urlHint: 'One project, read-only: https://mcp.supabase.com/mcp?project_ref=PROJECT_REF&read_only=true (features=database,docs picks tool groups)',
    secrets: [],
    config: { auth: { type: 'oauth2_authorization_code', clientAuth: 'basic' }, transport: 'streamable-http', policy: { allowAllTools: false, tools: [] }, settings: defaults },
  },
  {
    id: 'railway-mcp',
    name: 'Railway MCP',
    category: 'MCP server',
    description:
      "Railway's remote MCP server: projects, services, deployments, logs, variables. Sign in with your Railway account (project tokens are not accepted). Discover its tools after saving, then allow only the ones you need.",
    kind: 'mcp',
    slug: 'railway-mcp',
    url: 'https://mcp.railway.com',
    secrets: [],
    config: { auth: { type: 'oauth2_authorization_code', clientAuth: 'basic' }, transport: 'streamable-http', policy: { allowAllTools: false, tools: [] }, settings: defaults },
  },
];
