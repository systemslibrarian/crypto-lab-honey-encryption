def recover(oracle) -> bytes:
    info = oracle.info()
    passwords = info["dictionary"]         # the 32 possible passwords
    candidates = info["known_candidates"]  # candidates[i] belongs to passwords[i]
    print("known card:     ", info["known_card"].decode())
    print("first candidate:", candidates[0].decode())

    # TODO: find the password that was really used.
    password = passwords[0]  # a guess: right in 1 game out of 32

    # You may call decrypt only once per game.
    return oracle.decrypt(password)
