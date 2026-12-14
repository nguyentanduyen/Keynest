// Agent configuration snippets shown after issuing a token.

export function mcpUrl(proxyBase: string, projectSlug: string): string {
  return `${proxyBase}/p/${projectSlug}/mcp`;
}

export function httpUrl(proxyBase: string, projectSlug: string, connSlug: string): string {
  return `${proxyBase}/p/${projectSlug}/http/${connSlug}`;
}

/** Clone URL of a repository through Keynest; `repo` is its path on the git server (group/repo). */
export function gitUrl(proxyBase: string, projectSlug: string, connSlug: string, repo = '<group>/<repo>'): string {
  return `${proxyBase}/p/${projectSlug}/git/${connSlug}/${repo}.git`;
}

/**
 * Git setup for an agent: the token goes in an extra header for the git URLs of each connection
 * it covers (no prompt, so it suits agents), then clone or repoint an existing clone. The header
 * is per connection, not per project, so two tokens of one project do not overwrite each other.
 */
export function gitSnippet(proxyBase: string, projectSlug: string, connSlugs: [string, ...string[]], token: string): string {
  const url = gitUrl(proxyBase, projectSlug, connSlugs[0]);
  return [
    ...connSlugs.map((slug) => `git config --global http.${proxyBase}/p/${projectSlug}/git/${slug}/.extraHeader "Authorization: Bearer ${token}"`),
    `git clone ${url}`,
    '# or, in an existing clone:',
    `git remote set-url origin ${url}`,
  ].join('\n');
}

/** Normalizes a user-typed MCP server name to what `claude mcp add` accepts. */
export function sanitizeServerName(name: string): string {
  return name
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 64);
}

/**
 * Default MCP server name for a token. Tokens scoped to specific connections
 * get those slugs in the name, so two tokens of one project do not collide.
 */
export function defaultServerName(projectSlug: string, connections: string[], tokenName: string): string {
  const scoped = connections.filter((c) => c !== '*');
  const suffix = scoped.length > 0 && scoped.length <= 3 ? scoped.join('-') : connections.includes('*') ? '' : tokenName;
  return sanitizeServerName(['keynest', projectSlug, suffix].filter(Boolean).join('-'));
}

export function claudeCodeSnippet(proxyBase: string, projectSlug: string, token: string, serverName: string): string {
  return `claude mcp add --scope user --transport http ${serverName} \\\n  ${mcpUrl(proxyBase, projectSlug)} \\\n  --header "Authorization: Bearer ${token}"`;
}

export function claudeCodeRemoveSnippet(serverName: string): string {
  return `claude mcp remove --scope user ${serverName}`;
}

export function mcpJsonSnippet(proxyBase: string, projectSlug: string, token: string, serverName: string): string {
  return JSON.stringify(
    {
      mcpServers: {
        [serverName]: {
          type: 'http',
          url: mcpUrl(proxyBase, projectSlug),
          headers: { Authorization: `Bearer ${token}` },
        },
      },
    },
    null,
    2,
  );
}

export function curlSnippet(proxyBase: string, projectSlug: string, connSlug: string, token: string): string {
  return `curl -H "Authorization: Bearer ${token}" \\\n  ${httpUrl(proxyBase, projectSlug, connSlug)}/`;
}
