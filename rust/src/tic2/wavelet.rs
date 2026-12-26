//! Normal TIC2 inverse wavelet in the codec's packed coefficient layout.
//! This stage neither reads entropy data nor produces display-ready pixels.

type Vector = [i16; 16];
const TWO: Vector = [2; 16];

fn add(a: Vector, b: Vector) -> Vector {
    std::array::from_fn(|i| a[i].saturating_add(b[i]))
}
fn sub(a: Vector, b: Vector) -> Vector {
    std::array::from_fn(|i| a[i].saturating_sub(b[i]))
}
fn mul(a: Vector, b: Vector) -> Vector {
    std::array::from_fn(|i| a[i].wrapping_mul(b[i]))
}
fn shr(a: Vector, bits: u32) -> Vector {
    a.map(|v| v >> bits)
}
fn permq(a: Vector, control: u8) -> Vector {
    std::array::from_fn(|i| a[((control >> ((i / 4) * 2)) & 3) as usize * 4 + i % 4])
}
fn blendw(a: Vector, b: Vector, mask: u8) -> Vector {
    std::array::from_fn(|i| {
        if (mask >> (i % 8)) & 1 != 0 {
            b[i]
        } else {
            a[i]
        }
    })
}
fn blendd(a: Vector, b: Vector, mask: u8) -> Vector {
    std::array::from_fn(|i| {
        if (mask >> (i / 2)) & 1 != 0 {
            b[i]
        } else {
            a[i]
        }
    })
}
// AVX2 byte shifts operate separately within each 128-bit half; all recovered
// shifts and shuffle masks are aligned to signed sixteen-bit coefficients.
fn shift(a: Vector, words: usize, left: bool, group: usize) -> Vector {
    std::array::from_fn(|i| {
        let lane = i % group;
        if left {
            if lane >= words { a[i - words] } else { 0 }
        } else if lane + words < group {
            a[i + words]
        } else {
            0
        }
    })
}
fn shuffle(a: Vector, indices: [usize; 8]) -> Vector {
    std::array::from_fn(|i| {
        let source = indices[i % 8];
        if source < 8 { a[i / 8 * 8 + source] } else { 0 }
    })
}

fn coarse(tile: &mut [Vector; 256]) {
    let old = tile[255];
    let m160 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 2];
    let m180 = [0, 0, 0, 0, 0, 2, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0];
    let m1a0 = [0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2];
    let m1c0 = [0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0];
    let m1e0 = [0, 0, 0, 0, 1, 1, 1, 1, 0, 0, 0, 0, 2, 2, 2, 2];
    let m200 = [2, 2, 2, 2, 0, 0, 0, 0, 1, 1, 1, 1, 0, 0, 0, 0];
    let m220 = [0, 1, 0, 2, 0, 1, 0, 2, 0, 1, 0, 2, 0, 1, 0, 2];
    let m280 = [2, 0, 1, 0, 2, 0, 1, 0, 2, 0, 1, 0, 2, 0, 1, 0];
    let a = add(shr(sub(TWO, mul(permq(old, 0x40), m160)), 2), old);
    let b = add(shr(mul(permq(a, 0x0c), m180), 1), a);
    let c = blendd(b, blendw(b, a, 0xa0), 0xf0);
    let a = add(shr(sub(TWO, mul(shift(c, 2, true, 8), m1a0)), 2), c);
    let b = add(shr(mul(shift(a, 2, false, 8), m1c0), 1), a);
    let c = blendw(old, blendd(b, a, 0x88), 0xa0);
    let broadcast = std::array::from_fn(|i| old[8 + i % 4]);
    let a = add(
        shr(
            sub(
                sub(TWO, mul(shift(old, 4, true, 8), m1e0)),
                blendd([0; 16], broadcast, 0x0c),
            ),
            2,
        ),
        c,
    );
    let b = add(
        shr(
            add(
                blendd([0; 16], permq(a, 0x55), 0x30),
                mul(permq(a, 0xf9), m200),
            ),
            1,
        ),
        a,
    );
    let c = blendd(b, a, 0xcc);
    let a = add(
        shr(
            sub(
                sub(TWO, mul(shift(c, 1, true, 8), m220)),
                shuffle(c, [8, 2, 8, 8, 8, 6, 8, 8]),
            ),
            2,
        ),
        c,
    );
    let b = add(
        shr(
            add(
                shuffle(a, [8, 8, 1, 8, 8, 8, 5, 8]),
                mul(shift(a, 1, false, 8), m280),
            ),
            1,
        ),
        a,
    );
    tile[255] = blendw(b, a, 0xaa);
}

fn inverse_line(tile: &mut [Vector; 256], indices: &[usize], vertical: bool) {
    let pairs = indices.len() / 2;
    let first_high = tile[indices[0]];
    let last_high = tile[indices[indices.len() - 2]];
    let edge_high = if vertical {
        blendd(permq(first_high, 0xf9), last_high, 0xc0)
    } else {
        blendw(shift(first_high, 1, false, 4), last_high, 0x88)
    };
    for n in 0..pairs {
        let high = tile[indices[n * 2]];
        let next = if n + 1 < pairs {
            tile[indices[n * 2 + 2]]
        } else {
            edge_high
        };
        let low_at = indices[n * 2 + 1];
        tile[low_at] = add(tile[low_at], shr(sub(sub(TWO, high), next), 2));
    }
    let first_low = tile[indices[1]];
    let last_low = tile[indices[indices.len() - 1]];
    let edge_low = if vertical {
        blendd(permq(last_low, 0x90), first_low, 0x03)
    } else {
        blendw(shift(last_low, 1, true, 4), first_low, 0x11)
    };
    for n in 0..pairs {
        let previous = if n == 0 {
            edge_low
        } else {
            tile[indices[n * 2 - 1]]
        };
        let low = tile[indices[n * 2 + 1]];
        let high_at = indices[n * 2];
        tile[high_at] = add(tile[high_at], shr(add(previous, low), 1));
    }
}

/// Reconstructs one normal-wavelet tile in place, retaining native packed order.
/// The caller must select this only for normal tiles; SoS tiles use a different
/// inverse transform that is not implemented here.
pub fn inverse_wavelet(tile: &mut [[i16; 16]; 256]) {
    let offsets = [119, 127, 247, 255];
    let map = [
        [
            1904, 2032, 1906, 2034, 3952, 4080, 3954, 4082, 1912, 2040, 1914, 2042, 3960, 4088,
            3962, 4090,
        ],
        [
            1905, 2033, 1907, 2035, 3953, 4081, 3955, 4083, 1913, 2041, 1915, 2043, 3961, 4089,
            3963, 4091,
        ],
        [
            1908, 2036, 1910, 2038, 3956, 4084, 3958, 4086, 1916, 2044, 1918, 2046, 3964, 4092,
            3966, 4094,
        ],
        [
            1909, 1911, 2037, 2039, 1917, 1919, 2045, 2047, 3957, 3959, 4085, 4087, 3965, 3967,
            4093, 4095,
        ],
    ];
    let reordered: [Vector; 4] =
        std::array::from_fn(|v| std::array::from_fn(|i| tile[map[v][i] / 16][map[v][i] % 16]));
    for (at, value) in offsets.into_iter().zip(reordered) {
        tile[at] = value;
    }
    coarse(tile);
    inverse_line(tile, &[119, 247], true);
    inverse_line(tile, &[127, 255], true);
    inverse_line(tile, &[119, 127], false);
    inverse_line(tile, &[247, 255], false);
    for (length, vertical_step, horizontal_step) in [(4, 64, 4), (8, 32, 2), (16, 16, 1)] {
        for last in (240 + horizontal_step - 1..256).step_by(horizontal_step) {
            let indices: [usize; 16] = std::array::from_fn(|n| {
                if n < length {
                    last - (length - 1 - n) * vertical_step
                } else {
                    0
                }
            });
            inverse_line(tile, &indices[..length], true);
        }
        for last in (vertical_step - 1..256).step_by(vertical_step) {
            let indices: [usize; 16] = std::array::from_fn(|n| {
                if n < length {
                    last - (length - 1 - n) * horizontal_step
                } else {
                    0
                }
            });
            inverse_line(tile, &indices[..length], false);
        }
    }
}
