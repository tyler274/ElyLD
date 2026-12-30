//! Pure command-line LTO / object group interleaving kernel (K18).
//!
//! Preserves exact command-line relative order between ELF objects and LTO IR
//! inputs (`C1.1`) while reserving the `plugin_codegen_link_order` slot at the
//! position of the first claimed IR input so LTO codegen `.init`/`.fini`/`.ctors`
//! stay between pre-IR CRT and post-IR CRT (`C1.2`, `#1935`).

/// Returns the `link_order` slot reserved for LTO plugin codegen outputs, given
/// the number of regular objects preceding the first claimed IR input.
pub const fn first_lto_codegen_order(first_lto_objects_before: usize) -> u32 {
    first_lto_objects_before as u32
}

/// Returns the base `link_order` for a batch of regular objects starting at
/// `obj_cursor`, shifting by `+1` once the first claimed LTO group has been
/// emitted so `first_lto_codegen_order` stays strictly reserved between pre-IR
/// and post-IR objects.
pub const fn interleave_object_base_order(obj_cursor: usize, emitted_first_lto: bool) -> u32 {
    if emitted_first_lto {
        obj_cursor as u32 + 1
    } else {
        obj_cursor as u32
    }
}

/// One emitted batch produced by interleaving regular objects and LTO inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterleaveStep {
    /// Emit `count` regular objects starting at `obj_cursor`, assigning
    /// `link_order = base_order + i`.
    Objects {
        start: usize,
        count: usize,
        base_order: u32,
    },
    /// Emit `count` consecutive LTO inputs starting at `lto_start`.
    LtoBatch { start: usize, count: usize },
}

/// Runs the exact production interleaving schedule over `total_objects` regular
/// objects and `lto_objects_before` (the non-decreasing count of regular objects
/// preceding each claimed LTO input in command-line order), invoking `emit` for
/// each batch. Returns `Some(plugin_codegen_link_order)` when `lto_objects_before`
/// is non-empty.
pub fn schedule_interleave(
    total_objects: usize,
    lto_objects_before: &[usize],
    mut emit: impl FnMut(InterleaveStep),
) -> Option<u32> {
    if lto_objects_before.is_empty() {
        if total_objects > 0 {
            emit(InterleaveStep::Objects {
                start: 0,
                count: total_objects,
                base_order: 0,
            });
        }
        return None;
    }

    let codegen_order = first_lto_codegen_order(lto_objects_before[0]);
    let mut obj_cursor = 0usize;
    let mut emitted_first_lto = false;
    let mut lto_idx = 0usize;

    while lto_idx < lto_objects_before.len() {
        let objects_before = lto_objects_before[lto_idx];
        if objects_before > obj_cursor {
            let count = objects_before - obj_cursor;
            let base_order = interleave_object_base_order(obj_cursor, emitted_first_lto);
            emit(InterleaveStep::Objects {
                start: obj_cursor,
                count,
                base_order,
            });
            obj_cursor = objects_before;
        }

        let batch_start = lto_idx;
        while lto_idx < lto_objects_before.len() && lto_objects_before[lto_idx] == objects_before {
            lto_idx += 1;
        }
        emit(InterleaveStep::LtoBatch {
            start: batch_start,
            count: lto_idx - batch_start,
        });
        emitted_first_lto = true;
    }

    if total_objects > obj_cursor {
        let base_order = interleave_object_base_order(obj_cursor, emitted_first_lto);
        emit(InterleaveStep::Objects {
            start: obj_cursor,
            count: total_objects - obj_cursor,
            base_order,
        });
    }

    Some(codegen_order)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interleaves_crt_lto_archive_crt() {
        // Command line: [Obj0(crti), Obj1(crtbegin), Lto0, Lto1, Obj2(lib.a), Lto2, Obj3(crtend)]
        let mut steps = Vec::new();
        let codegen = schedule_interleave(4, &[2, 2, 3], |s| steps.push(s));
        assert_eq!(codegen, Some(2));
        assert_eq!(
            steps,
            vec![
                InterleaveStep::Objects {
                    start: 0,
                    count: 2,
                    base_order: 0,
                },
                InterleaveStep::LtoBatch { start: 0, count: 2 },
                InterleaveStep::Objects {
                    start: 2,
                    count: 1,
                    base_order: 3,
                },
                InterleaveStep::LtoBatch { start: 2, count: 1 },
                InterleaveStep::Objects {
                    start: 3,
                    count: 1,
                    base_order: 4,
                },
            ]
        );
    }
}

#[cfg(kani)]
mod verify {
    use super::*;

    /// K18: Interleaving preserves exact command-line relative order of every
    /// `(Obj, Lto)` pair, reserves `plugin_codegen_link_order` strictly between
    /// pre-IR and post-IR objects, assigns strictly increasing unique
    /// `link_order` values, and conserves total input count (C1.1 / C1.2).
    #[kani::proof]
    #[kani::unwind(10)]
    fn lto_object_interleaving_preserves_order_and_codegen_slot() {
        let n: usize = kani::any();
        if !(1..=6).contains(&n) {
            return;
        }

        let mut is_lto = [false; 6];
        let mut obj_orig_pos = [0usize; 6];
        let mut lto_orig_pos = [0usize; 6];
        let mut lto_before = [0usize; 6];
        let mut total_objs = 0usize;
        let mut total_ltos = 0usize;

        let mut i = 0usize;
        while i < n {
            is_lto[i] = kani::any();
            if is_lto[i] {
                lto_orig_pos[total_ltos] = i;
                lto_before[total_ltos] = total_objs;
                total_ltos += 1;
            } else {
                obj_orig_pos[total_objs] = i;
                total_objs += 1;
            }
            i += 1;
        }
        if total_ltos < 1 {
            return;
        }

        // Emit schedule into fixed arrays to check exact command-line reconstruction.
        let mut emitted_orig_pos = [0usize; 6];
        let mut emitted_len = 0usize;
        let mut obj_orders = [0u32; 6];
        let mut emitted_objs = 0usize;
        let mut emitted_ltos = 0usize;

        let codegen_order =
            schedule_interleave(total_objs, &lto_before[..total_ltos], |step| match step {
                InterleaveStep::Objects {
                    start,
                    count,
                    base_order,
                } => {
                    let mut k = 0usize;
                    while k < count {
                        let idx = start + k;
                        emitted_orig_pos[emitted_len] = obj_orig_pos[idx];
                        emitted_len += 1;
                        obj_orders[idx] = base_order + k as u32;
                        emitted_objs += 1;
                        k += 1;
                    }
                }
                InterleaveStep::LtoBatch { start, count } => {
                    let mut k = 0usize;
                    while k < count {
                        let idx = start + k;
                        emitted_orig_pos[emitted_len] = lto_orig_pos[idx];
                        emitted_len += 1;
                        emitted_ltos += 1;
                        k += 1;
                    }
                }
            })
            .expect("non-empty LTO inputs must yield a codegen order");

        // 1. Exact conservation of objects & LTO inputs.
        assert_eq!(emitted_objs, total_objs);
        assert_eq!(emitted_ltos, total_ltos);
        assert_eq!(emitted_len, n);

        // 2. Exact command-line order preservation: emitted sequence is 0, 1, ..., n-1.
        let mut p = 0usize;
        while p < n {
            assert_eq!(emitted_orig_pos[p], p);
            p += 1;
        }

        // 3. `plugin_codegen_link_order` sits strictly after every pre-IR object and strictly
        //    before every post-IR object, and object orders strictly increase.
        let first_lto_pos = lto_orig_pos[0];
        let mut o = 0usize;
        while o < total_objs {
            if obj_orig_pos[o] < first_lto_pos {
                assert!(obj_orders[o] < codegen_order);
            } else {
                assert!(obj_orders[o] > codegen_order);
            }
            if o > 0 {
                assert!(obj_orders[o] > obj_orders[o - 1]);
            }
            o += 1;
        }
    }
}
