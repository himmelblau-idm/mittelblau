"""Apply reviewed, source-bound compatibility patches to a disposable checkout."""
import hashlib
from pathlib import Path
import subprocess
import sys

source = Path(sys.argv[1]).resolve()
expected = {'MFA_utils.ps1': 'b68222d0328a33e4e508e88f75b14dcacba068b46eb8547f76163caea8dd0bd7', 'MFA.ps1': '0f462e03bbd253c567f254609e9424a5782b97ced6af3bc812ef18fafd30894e', 'PRT_Utils.ps1': 'd093b8471d43374699795b28dede755a0e132faf52c4ec9d2eff9c4d710d5ce9'}
for name, digest in expected.items():
    if hashlib.sha256((source / name).read_bytes()).hexdigest() != digest:
        raise SystemExit(f'AADInternals {name} differs from the reviewed pinned source')
patch = Path(__file__).resolve().parent / 'patches/aadinternals-portable.patch'
subprocess.run(['git', 'apply', '--check', str(patch)], cwd=source, check=True)
subprocess.run(['git', 'apply', str(patch)], cwd=source, check=True)
print('Applied reviewed AADInternals TOTP counter and PowerShell Core redirect patches; HTTP and cryptography remain real')
