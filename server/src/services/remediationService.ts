export function generateFix(vulnType: string, component: string): string {
  switch (vulnType.toLowerCase()) {
    case 'lfi':
    case 'path traversal':
      return `location ~ /\\.env { deny all; }`;
    case 'sqli':
      return `// Use prepared statements\n$stmt = $pdo->prepare('SELECT * FROM users WHERE id = :id');\n$stmt->execute(['id' => $userId]);`;
    case 'xss':
      return `// Sanitize output\necho htmlspecialchars($input, ENT_QUOTES, 'UTF-8');`;
    default:
      return `# Recommended: Update system and apply security patches\napt-get update && apt-get upgrade`;
  }
}
