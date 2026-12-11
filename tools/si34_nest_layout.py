"""Exact physical packing for the CM-C CAS Nest tree candidate.

The established native modules keep their original positions. Five additional
resident pages occupy a separate bank after the bounded 32 KiB Nest module.
This is one fixed offline layout, not a general relocation policy.
"""
PAGE = 4096
RESERVATION_KIB = 1852
PRIMARY_START = 0x11543000
PRIMARY_END = 0x116c2000
NEST_START = 0x116fe000
NEST_END = 0x11706000
OVERFLOW_END = 0x1170b000
CAPSULE_PAGES = 388


def page_banks(page_start, count):
    if type(page_start) is not int or page_start != PRIMARY_START:
        raise ValueError('Nest private table extent differs from the fixed layout')
    if type(count) is not int or count != CAPSULE_PAGES:
        raise ValueError('Nest tree capsule must contain its exact 388 retained pages')
    primary = (PRIMARY_END - PRIMARY_START) // PAGE
    extra = count - primary
    if primary != 383 or extra != 5 or NEST_END + extra * PAGE != OVERFLOW_END:
        raise ValueError('Nest capsule bank constants are inconsistent')
    return [dict(first_page=0, pages=primary, physical_start=PRIMARY_START,
                 physical_end=PRIMARY_END),
            dict(first_page=primary, pages=extra, physical_start=NEST_END,
                 physical_end=OVERFLOW_END)]


def page_addresses(banks):
    return [bank['physical_start'] + i * PAGE for bank in banks
            for i in range(bank['pages'])]


def verify_mapping(rows, declared_banks, page_start, reservation_end):
    expected = page_banks(page_start, len(rows))
    if declared_banks != expected or reservation_end != OVERFLOW_END:
        raise ValueError('Nest capsule banks/reservation differ from the fixed layout')
    if [row['pa'] for row in rows] != page_addresses(expected):
        raise ValueError('Nest capsule page order or physical placement differs')
    return PRIMARY_END


def final_extent(module_end):
    if module_end != NEST_END:
        raise ValueError('Nest module extent conflicts with the resident overflow bank')
    return OVERFLOW_END
