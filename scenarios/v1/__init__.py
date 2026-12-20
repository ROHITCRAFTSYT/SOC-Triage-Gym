"""Frozen v1 scenario generators.

``apt_campaign`` is composed from the phishing, lateral-movement and insider
generators, and it is a frozen evaluation task (see
``tests/_frozen_contract.py``). These are byte-for-byte copies of those three
generators as they stood when the contract was frozen, so the live versions in
``scenarios/`` can be fixed (label leaks, seed variety) without changing a
single ``apt_campaign`` episode.

Do not edit these files. Anything that changes their output changes
``apt_campaign`` and fails the frozen-contract test.
"""
