# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NamiQ LLC
"""Where an option goes on the command line. An option may be written before or after its command; one the command does not use ends the run with a message
that says where it belongs. Nothing a person typed is dropped without a word."""
from __future__ import annotations

import argparse
import copy

EVERYWHERE = ("--debug", "--keep", "--progress", "--quiet")      # every command takes these
# options first defined for a run without a command, and the commands that use them too
ALSO = {
    "recent": ("--deep", "--python", "--node", "--python-path", "--refresh", "--again", "--no-distro", "--report", "--no-wait", "--list", "--yes", "--discover"),
    "score": ("--deep", "--python", "--node", "--python-path", "--refresh", "--again", "--max-read", "--json"),
    "project": ("--again", "--refresh", "--no-distro", "--no-wait"),
    "enrich": ("--cve-file", "--again", "--refresh", "--no-distro"),
    "inventory": ("--deep", "--python", "--node", "--python-path", "--refresh"),
}
WITHOUT_COMMAND = "the scan without a command"
HINTS = {"--posture": "`lattice-scan score` already runs the scan and posture together.",
         "--score": "Write it as a command: lattice-scan score",
         "--fail-on": "For `score`, use --min-score N.",
         "--all": "The check of older software is `lattice-scan --discover --all`."}


def share(top: argparse.ArgumentParser, commands: dict[str, argparse.ArgumentParser]) -> None:
    """Give each command the shared options it uses. A copy keeps no default, so the top-level default stays in place until the person writes the option."""
    for name, parser in commands.items():
        parser.own_options = tuple(parser._option_string_actions)      # what a shortened option meant before the shared ones were added
        for option in EVERYWHERE + ALSO.get(name, ()):
            if option in parser._option_string_actions:
                continue
            action = copy.copy(top._option_string_actions[option])
            action.default = argparse.SUPPRESS
            if option == "--discover":
                action.help = argparse.SUPPRESS      # `recent` is that scan already
            elif option == "--refresh" and name in ("score", "project", "enrich"):
                action.help = "read again: use no saved image reading and no saved Lattice answer"
            elif action.help and action.help.startswith("with --discover: "):
                action.help = action.help[len("with --discover: "):]
            parser._add_action(action)


def _name(token: str, parser: argparse.ArgumentParser) -> str | None:
    """The option a token names for this parser, written out in full (argparse also takes an unambiguous start of a long option)."""
    name = token.split("=", 1)[0]
    if name in parser._option_string_actions:
        return name
    if name.startswith("--") and len(name) > 2:
        own = [n for n in getattr(parser, "own_options", ()) if n.startswith(name)]
        if len(own) == 1:
            return own[0]
        found = {a for n, a in parser._option_string_actions.items() if n.startswith(name)}
        if len(found) == 1:
            action = found.pop()
            return next(n for n in action.option_strings if n.startswith(name))
    return None


def _refuse(top, commands, option: str, command: str | None) -> None:
    takers = [c for c, p in commands.items() if option in p._option_string_actions]
    if option in top._option_string_actions:
        takers.insert(0, WITHOUT_COMMAND)
    here = f"`{command}`" if command else WITHOUT_COMMAND
    said = f"{option} does not apply to {here}."
    if option in EVERYWHERE:
        said = f"{option} could not be placed on this command line."
    elif takers:
        said += " It applies to: " + ", ".join(takers) + "."
    if option in HINTS and (option != "--fail-on" or command == "score"):
        said += " " + HINTS[option]
    top.exit(2, f"lattice-scan: {said}\n")


def _short_flags(argv: list[str]) -> list[str]:
    """-qq and the like written out one by one, where every letter is a flag that takes nothing."""
    out: list[str] = []
    for n, token in enumerate(argv):
        if token == "--":
            return out + argv[n:]
        out += [f"-{c}" for c in token[1:]] if len(token) > 2 and token[0] == "-" and set(token[1:]) <= {"q", "h"} else [token]
    return out


def _is_value(token: str) -> bool:
    """What argparse would take as the value of the option before it: not another option."""
    return token == "-" or not token.startswith("-") or token[1:].replace(".", "", 1).isdigit()


def arrange(argv: list[str], top: argparse.ArgumentParser, commands: dict[str, argparse.ArgumentParser]) -> list[str]:
    """argv with the options written before the command moved behind it. Exits 2 for an option the command (or the run without one) does not take.
    A line that cannot be read is returned for argparse to explain only when argparse is sure to refuse it, or no command follows an option."""
    argv = _short_flags(argv)
    before: list[tuple[str, list[str]]] = []
    i, command = 0, None
    while i < len(argv):
        token = argv[i]
        if token == "--":
            if before and any(t in commands for t in argv[i + 1:]):
                top.exit(2, "lattice-scan: remove the `--` before the command: the options in front of it would be lost.\n")
            return argv
        if not token.startswith("-"):
            if token not in commands:
                return argv                                   # not a command: argparse refuses the line
            command = token
            break
        name = _name(token, top)
        if name is None:
            option = token.split("=", 1)[0]
            later = next((t for t in argv[i + 1:] if t in commands), None)
            if any(option in p._option_string_actions for p in commands.values()) or option in HINTS:
                if later is None or option not in commands[later]._option_string_actions:
                    _refuse(top, commands, option, later)
                top.exit(2, f"lattice-scan: write {option} after `{later}`.\n")
            if later is not None:
                top.exit(2, f"lattice-scan: {option} was not understood before `{later}`: write it in full, or after the command.\n")
            return argv
        action = top._option_string_actions[name]
        if action.nargs == 0:
            if "=" in token:
                return argv                                   # a flag given a value: argparse refuses it
            before.append((name, [name]))
            i += 1
            continue
        if "=" in token:
            value, size = token.split("=", 1)[1], 1
        elif i + 1 < len(argv) and _is_value(argv[i + 1]):
            value, size = argv[i + 1], 2
        else:
            return argv                                       # the value is missing: argparse refuses it
        before.append((name, [f"{name}={value}"] if name.startswith("--") else [name, value]))
        i += size
    if command is None:
        return argv
    parser = commands[command]
    rest = argv[i + 1:]
    for n, token in enumerate(rest):
        if token == "--":
            break
        if token.startswith("-") and len(token) > 1:
            full = _name(token, parser)
            if full is None:
                option = token.split("=", 1)[0]
                if option in top._option_string_actions or option in HINTS or any(option in p._option_string_actions for p in commands.values()):
                    _refuse(top, commands, option, command)
            elif token.startswith("--"):
                rest[n] = full + token[len(token.split("=", 1)[0]):]
    asked = [t for n, t in enumerate(rest) if t == "score" and not (n and rest[n - 1].startswith("-") and "=" not in rest[n - 1]
                                                                   and getattr(parser._option_string_actions.get(_name(rest[n - 1], parser) or ""), "nargs", 0) != 0)]
    if asked and command in ("posture", "recent"):
        top.exit(2, "lattice-scan: `score` already runs the scan and posture together: lattice-scan score\n")
    moved: list[str] = []
    for name, tokens in before:
        if name in ("--help", "-h", "--version"):
            return argv
        # `--all` before a command is the older-software check; the commands that have an --all of their own mean something else by it
        if name not in parser._option_string_actions or (name == "--all" and command != "project"):
            _refuse(top, {c: p for c, p in commands.items() if not (name == "--all" and c != "project")}, name, command)
        moved += tokens
    return [command, *moved, *rest]
