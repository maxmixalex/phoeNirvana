"""Ported frozen predicates. All file reads use the explicit evidence argument."""
import struct
BASE, START, END = (268435456, 290697216, 290701312)
MODE = 'staged-no-replace-v1'
REDIRECTS = {268811232: 'pn34_save_guard', 268811272: 'pn34_save_frame_init', 268811416: 'pn34_save_xml_object', 268811480: 'pn34_save_xml_buffer', 268811960: 'pn34_save_xml_written', 268811536: 'pn34_save_page_object', 268811552: 'pn34_save_buffers_ready', 268811560: 'pn34_save_deflate_ready', 268811568: 'pn34_save_crypto_ready', 268811600: 'pn34_save_member_ready', 268811744: 'pn34_save_content_status', 268811776: 'pn34_save_content_finished'}
FWRITE_SITES = (268810520, 268810704, 268811204, 268811648, 272001988, 272002592, 272002748, 272002772, 272002992, 272004892, 272005184, 272005216, 272005508, 272005532, 272005568, 272005712)

def require(evidence, ok, message):
    if not ok:
        raise ValueError(message)

def branch(evidence, site, target, link=False):
    delta = target - site - 8
    require(evidence, delta % 4 == 0 and -(1 << 25) <= delta < 1 << 25, 'ARM branch range/alignment')
    return struct.pack('<I', (3942645760 if link else 3925868544) | delta >> 2 & 16777215)
