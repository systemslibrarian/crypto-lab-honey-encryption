def recover(oracle) -> bytes:
    info = oracle.info()
    for password, candidate in zip(info["dictionary"], info["known_candidates"]):
        if candidate == info["known_card"]:
            return oracle.decrypt(password)
    raise RuntimeError("the declared known card had no dictionary match")
