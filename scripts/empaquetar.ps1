<#
.SYNOPSIS
    Empaqueta el proyecto para desplegarlo a mano en el servidor.

.DESCRIPTION
    Genera dist\cron00-AAAAMMDD-HHMM.tar.gz con el estado ACTUAL de la carpeta (incluye cambios sin commit)
    y su suma SHA-256 (.sha256) para verificarlo en el servidor.

    - Respeta .gitignore: no incluye target\, .env, vault-certs\, backups\, dist\ ni herramientas locales.
    - Excluye lo marcado con export-ignore en .gitattributes (.github\, .vscode\).
    - Los archivos salen con saltos de línea LF (Linux), aunque en Windows estén en CRLF.
    - No modifica el índice ni el historial de Git: usa un índice temporal.

.EXAMPLE
    .\scripts\empaquetar.ps1
#>
[CmdletBinding()]
param(
    [string]$Salida = (Join-Path $PSScriptRoot '..\dist')
)

$ErrorActionPreference = 'Stop'

function Invoke-Git {
    $output = & git @args
    if ($LASTEXITCODE -ne 0) { throw "Falló: git $($args -join ' ')" }
    return $output
}

$raiz = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Push-Location $raiz
try {
    $topLevel = (Invoke-Git rev-parse --show-toplevel) -replace '/', '\'
    if ($topLevel.TrimEnd('\') -ne $raiz.TrimEnd('\')) {
        throw "La carpeta $raiz no es la raíz de su repositorio Git ($topLevel)."
    }

    # Índice temporal: arma el árbol con el estado actual sin tocar el índice real
    $indiceTemporal = Join-Path ([IO.Path]::GetTempPath()) ("cron00-index-" + [guid]::NewGuid())
    $env:GIT_INDEX_FILE = $indiceTemporal
    try {
        Invoke-Git read-tree HEAD | Out-Null
        # safecrlf=false: la conversión CRLF -> LF es justo lo que se busca; evita avisos por archivo
        Invoke-Git -c core.safecrlf=false add -A -- . | Out-Null
        Invoke-Git update-index --chmod=+x -- scripts/desplegar.sh | Out-Null
        $arbol = Invoke-Git write-tree
    }
    finally {
        Remove-Item Env:GIT_INDEX_FILE
        Remove-Item $indiceTemporal -ErrorAction SilentlyContinue
    }

    New-Item -ItemType Directory -Force -Path $Salida | Out-Null
    $nombre = "cron00-$(Get-Date -Format 'yyyyMMdd-HHmm').tar.gz"
    $archivo = Join-Path (Resolve-Path $Salida).Path $nombre
    Invoke-Git archive --format=tar.gz --prefix=cron00/ -o $archivo $arbol | Out-Null

    # Seguridad: el paquete no debe llevar secretos ni configuración local
    $contenido = & tar -tzf $archivo
    if ($LASTEXITCODE -ne 0) { throw "No se pudo leer el paquete generado." }
    $prohibidos = $contenido | Where-Object {
        $_ -match '(^|/)\.env$' -or $_ -match '/vault-certs/' -or $_ -match '\.(key|pem)$' -or $_ -match '/target/'
    }
    if ($prohibidos) {
        Remove-Item $archivo
        throw "El paquete incluía archivos que no deben desplegarse: $($prohibidos -join ', ')"
    }

    # Suma SHA-256 en el formato de 'sha256sum -c' (LF, sin BOM)
    $hash = (Get-FileHash $archivo -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText("$archivo.sha256", "$hash  $nombre`n")

    $archivos = @($contenido | Where-Object { -not $_.EndsWith('/') })
    Write-Host ""
    Write-Host "Paquete listo: $archivo" -ForegroundColor Green
    Write-Host "  Archivos:  $($archivos.Count)"
    Write-Host "  SHA-256:   $hash"
    Write-Host "  Base Git:  $(Invoke-Git rev-parse --short HEAD) (+ cambios sin commit)"
    Write-Host ""
    Write-Host "Siguiente paso (ver docs/DESPLIEGUE.md):"
    Write-Host "  scp `"$archivo`" `"$archivo.sha256`" usuario@servidor:/tmp/"
}
finally {
    Pop-Location
}
