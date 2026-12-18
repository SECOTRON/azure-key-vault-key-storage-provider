# Pester tests for the pure helpers in scripts/windows/integration.ps1. The functions are
# extracted from the real script (not copied), so the tests always cover the shipped code.
BeforeAll {
    $path = Join-Path $PSScriptRoot '../../scripts/windows/integration.ps1'
    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $path), [ref]$null, [ref]$null)
    $wanted = 'Step', 'Assert', 'Invoke-Native', 'ConvertFrom-B64Url', 'Same-Bytes', 'Say', 'Send-Telemetry'
    $defs = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $wanted -contains $n.Name }, $true)
    foreach ($d in $defs) { . ([scriptblock]::Create($d.Extent.Text)) }
    $script:results = New-Object System.Collections.Generic.List[object]
    $env:AKVKSP_PROGRESS_URL = $null
}

Describe 'ConvertFrom-B64Url' {
    It 'decodes base64url without padding, as Key Vault sends it' {
        Same-Bytes (ConvertFrom-B64Url 'AQAB') ([byte[]](1, 0, 1)) | Should -BeTrue
        Same-Bytes (ConvertFrom-B64Url 'AQA') ([byte[]](1, 0)) | Should -BeTrue
        Same-Bytes (ConvertFrom-B64Url '-_8') ([byte[]](0xFB, 0xFF)) | Should -BeTrue
    }
    It 'round-trips 256 bytes' {
        $big = [byte[]](0..255)
        $enc = [Convert]::ToBase64String($big).TrimEnd('=').Replace('+', '-').Replace('/', '_')
        Same-Bytes (ConvertFrom-B64Url $enc) $big | Should -BeTrue
    }
    It 'returns a byte array' {
        (ConvertFrom-B64Url 'AQAB') -is [byte[]] | Should -BeTrue
    }
}

Describe 'Step' {
    It 'records passes and failures without throwing' {
        $script:results.Clear()
        Step 'passing' { $true } | Out-Null
        Step 'failing' { Assert $false 'boom' } | Out-Null
        $script:results.Count | Should -Be 2
        $script:results[0].Ok | Should -BeTrue
        $script:results[1].Ok | Should -BeFalse
    }
    It 'does not shadow a $name used by the caller''s scriptblock' {
        $script:results.Clear()
        $name = 'loop-value'
        $seen = $null
        Step 'title' { $script:seen = $name } | Out-Null
        $script:seen | Should -Be 'loop-value'
    }
}

Describe 'Invoke-Native' -Skip:($IsWindows) {
    It 'captures exit code, stdout and stderr' {
        $r = Invoke-Native 'sh' @('-c', 'echo out; echo err 1>&2; exit 3')
        $r.Code | Should -Be 3
        $r.Output | Should -Match 'out'
        $r.Output | Should -Match 'err'
    }
    It 'kills a command that exceeds its timeout' {
        $r = Invoke-Native 'sh' @('-c', 'sleep 30') 2
        $r.Code | Should -Be -1
        $r.Output | Should -Match 'timed out'
    }
    It 'passes arguments containing spaces as one argument' {
        (Invoke-Native 'sh' @('-c', 'echo "$0"', 'two words')).Output | Should -Be 'two words'
    }
}
