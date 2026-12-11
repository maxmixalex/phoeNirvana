"""Derive a replacement expectation only from a complete readonly native read."""
from pathlib import Path
from si34_launcher_manifest import check,read_json,pinned,file_pin
from si34_reset_inventory_compare import inventory,CONTAINER
MODEL='ec55244f4a56abfab0b864c12d36474b5296e195e109a8780479fce9345d34e6'

def from_native(result_path,parent_path):
    result_path=Path(result_path);parent_path=Path(parent_path)
    parent=read_json(parent_path);native=read_json(result_path)
    check(parent['schema']=='si34-live-launcher-model-result/2' and
          parent['model_segment_accepted']is True and parent['source_inputs_unchanged']is True and
          parent['container_staging']['staged_only']is True and
          parent['container_staging']['staged_file_verified']is True and
          parent['container_staging']['canonical_container_verified']is False,
          'requires accepted ordinary staged-only alias GET parent')
    media=parent['paired_state']['NAND'];pinned(media,138412032)
    models=[x for x in native['source_pins']if x['sha256']==MODEL]
    check(len(models)==1,'unreviewed frozen native inventory model')
    # Rechecks exact raw/model/source/input pins, native read/EOF/close counts,
    # RAM-vs-JSON rows, CPU/mount/format status and complete zero-write audit.
    rows,verification=inventory(result_path,media,models[0])
    matches=[x for x in rows if x['path']==CONTAINER]
    check(len(matches)==1 and matches[0]['attr']==32 and matches[0]['bytes']==31879168,
          'requires exact complete old canonical file')
    refs=dict(previous_native_result=verification['result'],previous_native_inventory=verification['inventory'],
        previous_native_RAM=verification['RAM'],previous_native_audit=verification['audit'],
        previous_native_parent=file_pin(parent_path))
    scope=dict(complete_native_inventory_read=True,default_old_baseline_exact_match=native['inventory']['exact_matches_baseline'],
        original_parent_NAND=media,readonly_query_verified=native.get('outer_capacity',{}).get('readonly_original_ARM_query_verified',False),
        source='complete original ARM readonly file inventory; no inference from r4Home contents',hardware=False)
    return matches[0],refs,scope
