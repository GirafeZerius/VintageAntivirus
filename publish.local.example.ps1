# Copy to publish.local.ps1 (ignored by git) and use your own server.
$server  = 'user@example.com'
$sshKey  = "$env:USERPROFILE\.ssh\id_ed25519"
$webRoot = '/var/www/html/updates'
