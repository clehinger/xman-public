#!/usr/bin/env python3
"""Shared account preflight and existing AWS CLI wrapper; no credential failover."""
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys

POLICY = Path(__file__).with_name('aws-accounts.json')
PROFILE_KEYS = ('AWS_PROFILE', 'AWS_DEFAULT_PROFILE')
DEPLOY = re.compile(r'^(deploy|setup|provision|configure|migrate|seed|destroy|teardown|retire)(?:[._:/-]|$)', re.I)
ASSIGN = re.compile(r'^([A-Za-z_][A-Za-z0-9_]*)=(.*)$', re.S)
ARN_ACCOUNT = re.compile(r'arn:aws(?:-[a-z]+)?:[^:]*:[^:]*:([0-9]{12}):')

class Refused(Exception):
    pass

def load_policy():
    return validate(json.loads(POLICY.read_text()))

def validate(policy):
    for root, entry in policy['repositories'].items():
        if not Path(root).is_absolute() or type(entry.get('deploy')) is not bool:
            raise Refused('Invalid repository registration.')
        if entry['deploy'] and (not re.fullmatch(r'[0-9]{12}', entry.get('account', '')) or not entry.get('profile')):
            raise Refused('Invalid account registration.')
        for extra in entry.get('additional', []):
            if not entry['deploy'] or not re.fullmatch(r'[0-9]{12}', extra.get('account', '')) or not extra.get('profile') or extra['profile'] == entry['profile']:
                raise Refused('Invalid additional account registration.')
    if not Path(policy['aws_cli']).is_absolute():
        raise Refused('The configured AWS CLI path must be absolute.')
    return policy

def repository(cwd):
    result = subprocess.run(['git', '-C', str(cwd), 'rev-parse', '--path-format=absolute', '--git-common-dir'], capture_output=True, text=True, timeout=5)
    if result.returncode:
        raise Refused('AWS work requires a registered repository context.')
    return str(Path(result.stdout.strip()).resolve().parent)

def registration(policy, cwd):
    root = repository(cwd)
    entry = policy['repositories'].get(root)
    if entry is None:
        raise Refused('Repository is not registered for AWS operations.')
    if not entry['deploy']:
        raise Refused('AWS deployment is disabled for this archived repository.')
    return entry

def explicit_profile(argv):
    found = []
    for i, arg in enumerate(argv):
        if arg == '--profile':
            if i + 1 == len(argv) or argv[i + 1].startswith('-'):
                raise Refused('AWS --profile is missing its value.')
            found.append(argv[i + 1])
        elif arg.startswith('--profile='):
            found.append(arg.split('=', 1)[1])
    if len(found) > 1 or any(not p for p in found):
        raise Refused('AWS profile selection is empty or ambiguous.')
    return found[0] if found else None

def credential_environment(entry, env, profile, route_default=True):
    checked = dict(env)
    if any(k in checked and not checked[k] for k in PROFILE_KEYS):
        raise Refused('An explicitly selected AWS profile is empty.')
    if route_default and not profile and not any(k in checked for k in PROFILE_KEYS):
        # Preserve the prior wrapper's explicit per-repository default routing.
        checked['AWS_PROFILE'] = entry['profile']
        checked['AWS_DEFAULT_PROFILE'] = entry['profile']
    if any(k.startswith('AWS_ENDPOINT_URL') and v for k, v in checked.items()):
        raise Refused('Endpoint overrides prevent the required AWS account attestation.')
    return checked

def identity(policy, cwd, env, profile):
    command = [policy['aws_cli']]
    if profile is not None:
        command += ['--profile', profile]
    command += ['sts', 'get-caller-identity', '--query', 'Account', '--output', 'text', '--no-cli-pager', '--cli-connect-timeout', '5', '--cli-read-timeout', '8']
    result = subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True, timeout=18)
    if result.returncode or not re.fullmatch(r'[0-9]{12}', result.stdout.strip()):
        raise Refused('AWS identity could not be verified. No alternate credentials were tried.')
    return result.stdout.strip()

def attest(policy, cwd, env, argv, resolve=identity, route_default=True):
    entry = registration(policy, cwd)
    profile = explicit_profile(argv)
    if any(p in policy.get('blocked_profiles', []) for p in [profile, *(env.get(k) for k in PROFILE_KEYS)] if p is not None):
        raise Refused('An explicitly selected legacy AWS profile is blocked.')
    if any(a == '--no-sign-request' or a.startswith('--endpoint-url') for a in argv):
        raise Refused('Unsigned or endpoint-overridden AWS calls cannot be account-verified.')
    # An explicitly selected profile may name one of the repository's additional accounts;
    # otherwise the primary account applies. Default routing always uses the primary.
    selected = profile or env.get('AWS_PROFILE') or env.get('AWS_DEFAULT_PROFILE')
    expected = next((x['account'] for x in entry.get('additional', []) if x['profile'] == selected), entry['account'])
    for i, arg in enumerate(argv):
        accounts = ARN_ACCOUNT.findall(arg)
        for flag in ('--account-id', '--registry-id', '--aws-account-id', '--target-account'):
            if arg.startswith(flag + '='):
                accounts.append(arg.split('=', 1)[1])
            elif arg == flag and i + 1 < len(argv):
                accounts.append(argv[i + 1])
        for account in accounts:
            if account != expected:
                raise Refused('AWS resource ARN targets a different account than this repository.')
    checked = credential_environment(entry, env, profile, route_default)
    actual = resolve(policy, cwd, checked, profile)
    if actual != expected:
        raise Refused('Expected AWS account %s; selected credentials resolve to %s. Nothing was executed.' % (expected, actual))
    return checked

def diagnostic(argv):
    # Identity inspection and CLI metadata are not deployments; keep login diagnosis usable.
    if argv == ['--version'] or argv == ['help']:
        return True
    values = []
    skip = False
    for arg in argv:
        if skip:
            skip = False
            continue
        if arg in ('--profile', '--region', '--output', '--query'):
            skip = True
        elif not arg.startswith('--'):
            values.append(arg)
    return values[:2] in (['sts', 'get-caller-identity'], ['configure', 'list-profiles'], ['configure', 'list'], ['configure', 'get'], ['sso', 'login'], ['sso', 'logout'])

def word(raw, variables):
    if raw.startswith("'") and raw.endswith("'"):
        return raw[1:-1]
    parts = shlex.split(raw) if raw else []
    value = parts[0] if parts else ''
    if raw and raw[0] not in ('\"', "'") and (value == '~' or value.startswith('~/')):
        value = variables.get('HOME', str(Path.home())) + value[1:]
    if '$(' in value or '`' in value or re.search(r'\$\{[^}]*[:-]', value):
        raise Refused('Dynamic shell credential or directory selection cannot be verified before execution.')
    def expand(match):
        key = match.group(1) or match.group(2)
        if key not in variables:
            raise Refused('A required shell variable is not available to the account guard.')
        return variables[key]
    return re.sub(r'\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)', expand, value)

def shell_segments(command):
    # Here-doc data written by cat/tee or passed to an interpreter is not a shell AWS call.
    # This guard does not claim to analyze opaque program bodies or arbitrary SDK code.
    lines = command.replace('\\\n', '').splitlines()
    kept = []
    delimiter = None
    for line in lines:
        if delimiter:
            if line.strip() == delimiter:
                delimiter = None
            continue
        match = re.search(r'<<-?\s*[\'\"]?([A-Za-z_][A-Za-z0-9_]*)[\'\"]?', line)
        if match:
            if re.match(r'\s*(?:bash|sh|zsh)\b', line) and re.search(r'\baws\b|deploy', command, re.I):
                raise Refused('Shell here-doc execution is not supported by the AWS preflight; use an explicit script entrypoint.')
            delimiter = match.group(1)
        kept.append(line)
    lexer = shlex.shlex('\n'.join(kept), posix=False, punctuation_chars=';&|\n')
    lexer.whitespace = ' \t\r'
    lexer.whitespace_split = True
    lexer.commenters = ''
    current = []
    comment = False
    for token in lexer:
        if token == '\n':
            comment = False
        elif comment:
            continue
        elif token.startswith('#'):
            comment = True
            continue
        if token in (';', '&&', '||', '|', '&', '\n'):
            if current:
                yield current
                current = []
        else:
            # Newline is whitespace within some shlex tokens; normalize via line-based commands.
            current.append(token)
    if current:
        yield current

def cargo_aws_feature(tokens):
    """Recognize the literal feature value, never an executable or test argument."""
    args = list(tokens)
    if args and args[0] == 'command':
        args.pop(0)
    if args and Path(args[0].strip('\'"')).name == 'rustup':
        if len(args) < 5 or args[1] != 'run':
            return False
        args = args[3:]
    if len(args) < 2 or Path(args[0].strip('\'"')).name != 'cargo' or args[1] not in ('check', 'build', 'test', 'clippy'):
        return False
    occurrences = [i for i, token in enumerate(args) if token == 'aws']
    boundary = args.index('--') if '--' in args else len(args)
    return bool(occurrences) and all(i < boundary and args[i - 1] == '--features' for i in occurrences)

def sensitive(raw):
    tokens = list(raw)
    if tokens and tokens[0] == 'env':
        tokens.pop(0)
    while tokens and ASSIGN.match(tokens[0]):
        tokens.pop(0)
    if not tokens:
        return False
    name = Path(tokens[0].strip('\'"')).name
    if name == 'command' and len(tokens) > 1:
        if tokens[1] in ('-v', '-V'):
            return False
        name = Path(tokens[1].strip('\'"')).name
    if name == 'aws' or DEPLOY.match(name):
        return True
    if name in ('bash', 'sh', 'zsh', 'python', 'python3', 'node', 'npx', 'tsx') and len(tokens) > 1:
        if name in ('bash','sh','zsh') and tokens[1] == '-c' and any(re.search(r'\baws\b|deploy', t) for t in tokens[2:]):
            raise Refused('Nested shell execution cannot be credential-verified; use an explicit entrypoint.')
        return DEPLOY.match(Path(tokens[1].strip('\'"')).name) is not None
    if name in ('pnpm', 'npm', 'yarn'):
        return any(DEPLOY.match(t.strip('\'"')) for t in tokens[1:])
    if cargo_aws_feature(tokens):
        return False
    if name not in ('echo', 'printf', 'rg', 'grep', 'cat', 'sed', 'awk', 'head', 'tail', 'git', 'find', 'ls', 'which', 'type', 'test', '[') and 'aws' in tokens[1:]:
        raise Refused('Unsupported AWS shell launcher; credential context cannot be established.')
    return False

def hook(payload, policy, env=None, resolve=identity):
    command = payload.get('tool_input', {}).get('command')
    if not isinstance(command, str):
        raise Refused('Hook command input is missing or invalid.')
    cwd = payload.get('cwd')
    if not isinstance(cwd, str) or not Path(cwd).is_dir():
        raise Refused('Hook working directory is missing or invalid.')
    segments = list(shell_segments(command))
    if not any(sensitive(raw) for raw in segments):
        return {}
    if policy is None:
        policy = load_policy()
    base_env = dict(os.environ if env is None else env)
    variables = dict(base_env)
    credential_refresh = False
    for raw in segments:
        local = dict(base_env)
        tokens = list(raw)
        if tokens and tokens[0] == 'env':
            tokens.pop(0)
            if tokens and tokens[0].startswith('-'):
                raise Refused('Unsupported env options prevent credential-context verification.')
        while tokens and ASSIGN.match(tokens[0]):
            match = ASSIGN.match(tokens.pop(0))
            value = word(match.group(2), variables)
            local[match.group(1)] = value
            if not tokens:
                variables[match.group(1)] = value
                if match.group(1) in base_env:
                    base_env[match.group(1)] = value
        if not tokens:
            continue
        exe = word(tokens[0], variables)
        if exe == 'export':
            for value in tokens[1:]:
                match = ASSIGN.match(value)
                if match:
                    key, val = match.group(1), word(match.group(2), variables)
                else:
                    key, val = value, variables.get(value, '')
                variables[key] = base_env[key] = val
            continue
        if exe == 'cd':
            if len(tokens) != 2:
                raise Refused('AWS preflight requires an explicit directory change.')
            cwd = str((Path(cwd) / word(tokens[1], variables)).resolve())
            continue
        if exe in ('.', 'source', 'eval'):
            if re.search(r'\baws\b|deploy', command, re.I):
                raise Refused('Sourced or evaluated shell state cannot be verified before AWS execution.')
            continue
        if exe == 'command' and len(tokens) > 1:
            if tokens[1] in ('-v', '-V'):
                continue
            tokens = tokens[1:]
            exe = word(tokens[0], variables)
        basename = Path(exe).name
        aws = basename == 'aws'
        script = DEPLOY.match(basename) is not None
        if basename in ('bash', 'sh', 'zsh', 'python', 'python3', 'node', 'npx', 'tsx') and len(tokens) > 1:
            script = DEPLOY.match(Path(tokens[1].strip('\'\"')).name) is not None
        package = basename in ('pnpm', 'npm', 'yarn') and any(DEPLOY.match(t.strip('\'\"')) for t in tokens[1:])
        if not (aws or script or package):
            continue
        args = [word(t, variables) for t in tokens[1:]]
        if script:
            target = exe if DEPLOY.match(basename) else args[0]
            candidate = (Path(cwd) / target).resolve()
            if candidate.is_file() and repository(candidate.parent) != repository(cwd):
                raise Refused('Deployment entrypoint belongs to another repository; run from its owning checkout.')
        if aws and diagnostic(args):
            if 'sso' in args:
                credential_refresh = True
            continue
        if credential_refresh:
            raise Refused('Run credential refresh separately before AWS operations or deployment.')
        if not aws:
            selected = [local[k] for k in PROFILE_KEYS if k in local]
            if len(set(selected)) > 1 or ('AWS_DEFAULT_PROFILE' in local and 'AWS_PROFILE' not in local):
                raise Refused('Deployment launch has ambiguous CLI/SDK profile settings; select AWS_PROFILE consistently.')
            if explicit_profile(args) is not None:
                # A script may consume --profile differently from the AWS CLI. Its launch
                # credentials must be safe independently of that script argument.
                attest(policy, cwd, local, [], resolve, route_default=False)
        resolved_exe = shutil.which(exe, path=local.get('PATH')) if aws else None
        guarded = policy.get('guarded_aws')
        routes_default = bool(resolved_exe and guarded and Path(resolved_exe).resolve() == Path(guarded).resolve())
        attest(policy, cwd, local, args, resolve, route_default=routes_default)

    return {}

def diagnostic_environment(policy, cwd, env, args):
    if args in (['--version'], ['help']):
        return env
    try:
        root = repository(cwd)
    except Refused:
        return env
    entry = policy['repositories'].get(root)
    if entry is not None and entry['deploy']:
        return credential_environment(entry, env, explicit_profile(args))
    return env

def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else '--hook'
    try:
        if mode == '--hook':
            def deadline(_signal, _frame):
                raise Refused('Account verification exceeded its time budget. Nothing was executed.')
            signal.signal(signal.SIGALRM, deadline)
            signal.alarm(25)
            try:
                print(json.dumps(hook(json.load(sys.stdin), None)))
            finally:
                signal.alarm(0)
        elif mode == '--aws':
            policy = load_policy()
            args = sys.argv[2:]
            env = diagnostic_environment(policy, os.getcwd(), dict(os.environ), args) if diagnostic(args) else attest(policy, os.getcwd(), dict(os.environ), args)
            os.execve(policy['aws_cli'], [policy['aws_cli'], *args], env)
        else:
            raise Refused('Unknown account-guard invocation mode.')
    except (Refused, OSError, ValueError, subprocess.SubprocessError) as error:
        # Do not expose AWS stderr, environment values, or secret-bearing command strings.
        message = str(error) if isinstance(error, Refused) else 'Required account-guard input, policy, or identity operation failed.'
        if mode == '--hook':
            print(json.dumps({'hookSpecificOutput': {'hookEventName': 'PreToolUse', 'permissionDecision': 'deny', 'permissionDecisionReason': 'AWS account guard: ' + message}}))
        else:
            print('AWS account guard: ' + message, file=sys.stderr)
            sys.exit(2)

if __name__ == '__main__':
    main()
