#!/usr/bin/env python3
"""Encode the author's transparent wordmark as bounded 4-bit grayscale runs."""
import argparse
import hashlib
from pathlib import Path
from PIL import Image

AUTHOR_SHA = 'feb47edc752f0b204a7c44a5e40c0c8febbd3afc197ba13cbe4b9882eab4830f'
PUBLIC_SHA = 'bf5c877e14768f6ffec965fe216c1993c5730b04a7a45432316651b48682addf'

def encode(path):
    data = Path(path).read_bytes()
    if hashlib.sha256(data).hexdigest() not in (AUTHOR_SHA, PUBLIC_SHA):
        raise ValueError('Expected the authorized wordmark or its pixel-identical public PNG')
    image = Image.open(path).convert('RGBA')
    bounds = image.getbbox()
    if bounds != (53, 88, 268, 121):
        raise ValueError('Unexpected author artwork bounds')
    pixels = list(image.crop(bounds).get_flattened_data())
    values = []
    for red, green, blue, alpha in pixels:
        if red != green or green != blue:
            raise ValueError('Expected a neutral wordmark')
        values.append(((255-red)*alpha*15 + 32512)//65025)
    runs = []
    start = 0
    while start < len(values):
        end = start+1
        while end < len(values) and end-start < 271 and values[end] == values[start]:
            end += 1
        count=end-start
        if count >= 16:
            runs.extend([(values[start] << 4) | 15, count-16])
        else:
            runs.append((values[start] << 4) | (count-1))
        start = end
    return runs

def header(runs):
    palette = [(((n*31+7)//15)<<11) | (((n*63+7)//15)<<5) | ((n*31+7)//15) for n in range(16)]
    lines = ['/* SPDX-License-Identifier: MIT',
             ' * Generated from the user-authored logo.png; no TI bitmap.',
             ' * Original SHA-256: '+AUTHOR_SHA, ' * Rebuild with tools/encode_boot_logo.py. */',
             '#ifndef PN_BOOT_LOGO_H', '#define PN_BOOT_LOGO_H',
             '#define PNBA_LOGO_X 52u', '#define PNBA_LOGO_Y 62u',
             '#define PNBA_LOGO_WIDTH 215u', '#define PNBA_LOGO_HEIGHT 33u',
             'static const uint16_t pn_logo_gray[16] = {',
             '    '+','.join('0x%04x'%x for x in palette)+'};',
             '/* High nibble: gray; low nibble: run length minus one.',
             ' * Low nibble 15 adds the next byte to a base length of16. */',
             'static const uint8_t pn_logo_runs[] = {']
    for n in range(0,len(runs),24):
        lines.append('    '+','.join('0x%02x'%x for x in runs[n:n+24])+',')
    lines += ['};','#endif','']
    return '\n'.join(lines)

if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input',type=Path)
    parser.add_argument('output',type=Path)
    args=parser.parse_args()
    runs=encode(args.input);args.output.write_text(header(runs))
    print('Encoded %d bytes for the 215x33 author wordmark'%len(runs))
