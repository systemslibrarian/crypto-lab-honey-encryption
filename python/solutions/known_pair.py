def recover(oracle) -> bytes:
    info = oracle.info()
    # Every password gives a valid card, but only the shared
    # password gives the card we already know.
    for password, candidate in zip(info["dictionary"], info["known_candidates"]):
        if candidate == info["known_card"]:
            # The target card was encrypted with the same password.
            return oracle.decrypt(password)
    raise RuntimeError("no password gives the known card")
