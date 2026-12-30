<div align="center">

# 🔐 passforge

### Is your password actually strong — or just decorated?

**An offline password strength analyser and generator. It scores your
password the way an attacker would guess it, and forges better ones.**

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=flat-square&logo=python&logoColor=white)
![Licence](https://img.shields.io/badge/Licence-MIT-green?style=flat-square)
![Offline](https://img.shields.io/badge/Privacy-100%25%20offline-orange?style=flat-square)
![Tests](https://img.shields.io/badge/Tests-10%20passing-brightgreen?style=flat-square)

</div>

---

## Why I built this

Most "strong" passwords are a weak word in a costume: `P@ssw0rd123!`
feels clever and falls in seconds, because cracking tools try exactly
those decorations first. Online strength checkers ask you to type your
real password into a website — which is its own risk.

**passforge** runs completely offline. Nothing is stored, nothing is
sent anywhere, and the check prompt hides your input.

## What it catches

| Pattern | Example |
|---|---|
| Common passwords, even decorated | `password`, `P@ssw0rd123!`, `qwerty123` |
| Keyboard walks | `qwertyuiop`, `asdfgh`, `1qaz2wsx` |
| Sequences and repeats | `abcd1234`, `aaa111` |
| Years and date-like numbers | `Jaipur@2024` |
| The classic Word+digits+symbol shape | `Summer2024!` |
| Short length / few character types | — |

It reports an entropy estimate in bits, a 0–4 strength score, and a
rough offline crack time at 10 billion guesses per second.

## Quick start

```bash
git clone https://github.com/mugeesgotmug/passforge.git
cd passforge

python3 passforge.py check          # prompts; input stays hidden
python3 passforge.py generate --length 20
python3 passforge.py passphrase --words 6
```

```
Strength: very weak (0/4)
Entropy:  10.0 bits
Offline crack time at 10B guesses/sec: about 1 second
  - This is (or is decorated from) a very common password — it is
    among the first guesses in every attack.
```

Passphrases are generated from a built-in word list with a
cryptographically secure random source (`secrets`), same as generated
passwords. Six words is a good default for something you must memorise;
for everything else, generate a long password and keep it in a password
manager.

## Tests

```bash
python3 -m pytest tests/
```

## Roadmap

- [ ] Larger common-password list (top 10k, still offline)
- [ ] Check against your own name/city/company words
- [ ] Hindi explanations
- [ ] Web demo that runs entirely in the browser

## A note on safety

passforge is a heuristic aid, not a guarantee. A strong score does not
make a reused password safe — uniqueness per account matters as much as
strength. Never type a real password into a website that offers to
"check" it for you.

## About me

I'm **Mugees Khan**, a cybersecurity builder from Jaipur, India. This
is part of a series of practical security projects I'm shipping in
public — see also [phishguard](https://github.com/mugeesgotmug/phishguard),
an offline phishing-URL checker.

⭐ If passforge helps you retire a weak password, a star means a lot.

## Licence

MIT — use it, fork it, improve it.
