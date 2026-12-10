# OpsGuard AI - M0 environment check (Windows PowerShell). Prints versions only; no secrets.
"== OS =="; (Get-CimInstance Win32_OperatingSystem).Caption; "PowerShell $($PSVersionTable.PSVersion)"
foreach ($c in 'git','python','py','pip','node','npm','docker','uv','ollama') {
  if (Get-Command $c -ErrorAction SilentlyContinue) { "{0,-8} {1}" -f $c, ((& $c --version 2>&1) | Select-Object -First 1) }
  else { "{0,-8} NOT FOUND" -f $c }
}
"== Docker Compose =="; docker compose version 2>&1 | Select-Object -First 1
"== RAM (GB) =="; [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 1)
"== Ollama models =="; ollama list 2>&1
"== qwen3.5:4b capabilities =="; ollama show qwen3.5:4b 2>&1 | Select-Object -First 25
"== Port 8090 (ThunderID) in use? =="; if (Get-NetTCPConnection -LocalPort 8090 -ErrorAction SilentlyContinue) { "IN USE" } else { "free" }
