"""Test del rilevamento automatico della libreria PKCS#11 (default_module).

Non tocca token reali: simula la piattaforma e l'esistenza dei file, così da
verificare la priorità (env > Bit4id > OpenSC > SoftHSM) su Windows/macOS/Linux.
"""
from __future__ import annotations

import os

from corianosign import pkcs11_sign as k


def _only_existing(paths, monkeypatch):
    """Fa risultare esistenti SOLO i percorsi indicati (gli altri no)."""
    want = set(paths)
    monkeypatch.setattr(os.path, "exists", lambda p: p in want)


# NB: i path Windows si costruiscono con os.path.join, che usa il separatore
# dell'HOST (su macOS/Linux la CI produce "/"): confrontiamo con os.path.join e
# non con stringhe backslash fisse, così il test è valido su qualsiasi host.
def test_candidati_bit4id_su_windows(monkeypatch):
    monkeypatch.setattr(k.sys, "platform", "win32")
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    cands = k._candidate_modules()
    bit4id = os.path.join(r"C:\Windows", "System32", "bit4xpki.dll")
    # la DLL Bit4id attuale in System32 è presente e PRIMA della OpenSC/SoftHSM
    assert bit4id in cands
    assert cands.index(bit4id) < cands.index(r"C:\SoftHSM2\lib\softhsm2-x64.dll")


def test_default_module_rileva_bit4id_windows(monkeypatch):
    monkeypatch.setattr(k.sys, "platform", "win32")
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    monkeypatch.delenv("PKCS11_MODULE", raising=False)
    bit4id = os.path.join(r"C:\Windows", "System32", "bit4xpki.dll")
    _only_existing([bit4id], monkeypatch)
    assert k.default_module() == bit4id


def test_env_ha_priorita(monkeypatch, tmp_path):
    lib = tmp_path / "mylib.dll"
    lib.write_bytes(b"x")
    monkeypatch.setenv("PKCS11_MODULE", str(lib))
    # anche se esiste pure un Bit4id, vince l'override esplicito
    monkeypatch.setattr(k.sys, "platform", "win32")
    assert k.default_module() == str(lib)


def test_bit4id_prima_di_opensc_su_linux(monkeypatch):
    monkeypatch.setattr(k.sys, "platform", "linux")
    monkeypatch.delenv("PKCS11_MODULE", raising=False)
    both = ["/usr/lib/libbit4xpki.so", "/usr/lib/opensc-pkcs11.so"]
    _only_existing(both, monkeypatch)
    assert k.default_module() == "/usr/lib/libbit4xpki.so"


def test_nessun_modulo_torna_none(monkeypatch):
    monkeypatch.setattr(k.sys, "platform", "win32")
    monkeypatch.delenv("PKCS11_MODULE", raising=False)
    _only_existing([], monkeypatch)
    assert k.default_module() is None
