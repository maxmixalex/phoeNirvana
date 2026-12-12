"""Exact pre-entry capacity data spans for the fixed CM Nest packing."""

BASE = 0x10000000


def check_capacity_spans(scalars, identity, image_bytes, nest=False, browser=False):
    """Keep sector words below power; admit identity only in owned capsule banks.

    The caller separately verifies the full page mapping, read-only ownership,
    exact configuration symbol and template data. This does not authorize a
    write or permit changing any code, page permission or live filesystem.
    """
    if (type(image_bytes) is not int or type(identity) is not int or
            len(scalars) != 3 or any(type(x) is not int for x in scalars) or
            type(nest) is not bool or type(browser) is not bool or (browser and not nest)):
        raise ValueError('invalid typed capacity spans')
    spans = [(x, x + 4) for x in scalars] + [(identity, identity + 24)]
    for i, (lo, hi) in enumerate(spans):
        if lo & 3 or not 0 <= lo < hi <= image_bytes or any(
                not (hi <= x or y <= lo) for x, y in spans[:i]):
            raise ValueError('invalid or overlapping capacity data extents')
    if any(not 0x1538000 <= lo < hi <= 0x16fc000 for lo, hi in spans[:3]):
        raise ValueError('capacity scalar outside its established module area')
    lo, hi = spans[-1]
    if nest:
        from si34_nest_layout import PRIMARY_START, PRIMARY_END, NEST_END, OVERFLOW_END
        expected_end=0x1170f000 if browser else OVERFLOW_END
        if image_bytes != expected_end - BASE or (lo >> 12) != ((hi - 1) >> 12):
            raise ValueError('Nest capacity identity crosses its fixed image/page')
        if not any(a - BASE <= lo < hi <= b - BASE for a, b in (
                (PRIMARY_START, PRIMARY_END), (NEST_END, OVERFLOW_END))):
            raise ValueError('Nest capacity identity is outside its resident banks')
    elif not 0x1538000 <= lo < hi <= 0x16fc000:
        raise ValueError('capacity identity outside the original resident region')

