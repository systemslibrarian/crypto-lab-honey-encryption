def recover(oracle) -> bytes:
    info = oracle.info()
    # TODO: use known_card and known_candidates to choose the shared password.
    return oracle.decrypt(info["dictionary"][0])
