use cfg_if::cfg_if;
use core::hash::{BuildHasher, Hash, Hasher};

// Faster hashers.
cfg_if! {
    if #[cfg(feature = "map-fxhash")] {
        #[doc(no_inline)]
        pub use rustc_hash::{self, FxHasher};

        cfg_if! {
            if #[cfg(all(feature = "std", feature = "rand"))] {
                use rustc_hash::FxRandomState as FxBuildHasherInner;
            } else {
                use rustc_hash::FxBuildHasher as FxBuildHasherInner;
            }
        }

        /// The [`FxHasher`] hasher builder.
        ///
        /// This is [`rustc_hash::FxBuildHasher`], unless both the "std" and "rand" features are
        /// enabled, in which case it will be [`rustc_hash::FxRandomState`] for better security at
        /// very little cost.
        pub type FxBuildHasher = FxBuildHasherInner;
    }
}

#[cfg(feature = "map-foldhash")]
#[doc(no_inline)]
pub use foldhash;

// Default hasher.
cfg_if! {
    if #[cfg(target_os = "zkvm")] {
        type DefaultHashBuilderInner = KeyedBuildHasher;
    } else if #[cfg(feature = "map-foldhash")] {
        type DefaultHashBuilderInner = foldhash::fast::RandomState;
    } else if #[cfg(feature = "map-fxhash")] {
        type DefaultHashBuilderInner = FxBuildHasher;
    } else if #[cfg(any(feature = "map-hashbrown", not(feature = "std")))] {
        type DefaultHashBuilderInner = hashbrown::DefaultHashBuilder;
    } else {
        type DefaultHashBuilderInner = std::collections::hash_map::RandomState;
    }
}

/// The default [`BuildHasher`] used by [`HashMap`](super::HashMap) and [`HashSet`](super::HashSet).
///
/// See [the module documentation](super) for more information on the default hasher.
#[derive(Clone, Default)]
#[allow(missing_copy_implementations, missing_debug_implementations)]
pub struct DefaultHashBuilder {
    inner: DefaultHashBuilderInner,
}

impl BuildHasher for DefaultHashBuilder {
    type Hasher = DefaultHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        DefaultHasher { inner: self.inner.build_hasher() }
    }

    #[inline]
    fn hash_one<T: Hash>(&self, x: T) -> u64
    where
        Self: Sized,
        Self::Hasher: Hasher,
    {
        self.inner.hash_one(x)
    }
}

/// The default [`Hasher`] used by [`HashMap`](super::HashMap) and [`HashSet`](super::HashSet).
///
/// See [the module documentation](super) for more information on the default hasher.
#[derive(Clone)]
#[allow(missing_debug_implementations)]
pub struct DefaultHasher {
    inner: <DefaultHashBuilderInner as BuildHasher>::Hasher,
}

macro_rules! forward_writes {
    ($( $write:ident ( $ty:ty ) , )*) => {$(
        #[inline(always)]
        fn $write(&mut self, arg: $ty) {
            self.inner.$write(arg);
        }
    )*}
}

impl Hasher for DefaultHasher {
    forward_writes! {
        write(&[u8]),
        write_u8(u8),
        write_u16(u16),
        write_u32(u32),
        write_u64(u64),
        write_u128(u128),
        write_usize(usize),
        write_i8(i8),
        write_i16(i16),
        write_i32(i32),
        write_i64(i64),
        write_i128(i128),
        write_isize(isize),
    }

    // feature(hasher_prefixfree_extras)
    #[cfg(feature = "nightly")]
    forward_writes! {
        write_length_prefix(usize),
        write_str(&str),
    }

    #[inline(always)]
    fn finish(&self) -> u64 {
        self.inner.finish()
    }
}

/// The keyed hasher of the maps on a 32-bit zkVM.
#[cfg(any(target_os = "zkvm", test))]
#[cfg_attr(not(target_os = "zkvm"), allow(dead_code))]
mod keyed {
    use core::{
        hash::{BuildHasher, Hasher},
        mem::MaybeUninit,
    };

    /// The bytes that [`seed`] takes.
    pub const SEED_BYTES: usize = 32;

    /// The multiplier `a` and after it the prime `p = 2^256 - 189`, as little-endian words: the
    /// second operand of the zkVM's product modulo the 256 bits that follow it.
    type Key = [u32; 16];

    const fn key(a: [u32; 8]) -> Key {
        let mut key = [u32::MAX; 16];
        let mut i = 0;
        while i < 8 {
            key[i] = a[i];
            i += 1;
        }
        key[8] = 189u32.wrapping_neg();
        key
    }

    /// The key of a program that sets none, no secret: digits of pi.
    const DEFAULT_KEY: Key = key([
        0x243f_6a88,
        0x85a3_08d3,
        0x1319_8a2e,
        0x0370_7344,
        0xa409_3822,
        0x299f_31d0,
        0x082e_fa98,
        0x6c4e_6c89,
    ]);

    static mut KEY: Key = DEFAULT_KEY;
    static mut SEEDED: bool = false;

    /// Sets the key of the hasher of every map to `seed`, random bytes that whoever chooses the
    /// keys of the maps cannot know.
    ///
    /// A map finds its keys only with the hasher it was filled with, so this has to run before
    /// the program makes the first map.  What the seed is changes the cost of a map and the
    /// order of its iterator, not what it holds: a program must not let a result depend on that
    /// order.
    ///
    /// # Panics
    /// Panics on another length than [`SEED_BYTES`], on a second call, and on a multiplier that
    /// is 0 or not below `2^256 - 379`.
    ///
    /// The statics have no lock: the zkVM runs one thread, and nothing holds a reference to them.
    pub fn seed(seed: &[u8]) {
        assert_eq!(seed.len(), SEED_BYTES, "the seed of the map hasher");
        let a: [u32; 8] = core::array::from_fn(|i| {
            u32::from_le_bytes([seed[4 * i], seed[4 * i + 1], seed[4 * i + 2], seed[4 * i + 3]])
        });
        assert!(a != [0; 8] && a[1..] != [u32::MAX; 7], "the seed of the map hasher");
        unsafe {
            assert!(!SEEDED, "the map hasher has a seed");
            SEEDED = true;
            KEY = key(a);
        }
    }

    #[repr(align(4))]
    struct Block(MaybeUninit<[u32; 8]>);

    impl Block {
        /// Up to 32 bytes and zeros after them: reads just `bytes` and writes the whole block.
        #[inline(always)]
        fn new(bytes: &[u8]) -> Self {
            let mut block = Self(MaybeUninit::uninit());
            let to = block.0.as_mut_ptr().cast::<u32>();
            let from = bytes.as_ptr();
            unsafe {
                if bytes.len() == 32 && from as usize % 4 == 0 {
                    copy_word(to, from.cast());
                    return block;
                }
                let words = bytes.len() / 4;
                let mut i = 0;
                while i < words {
                    to.add(i).write(from.add(4 * i).cast::<u32>().read_unaligned());
                    i += 1;
                }
                if bytes.len() % 4 != 0 {
                    let mut last = [0; 4];
                    last[..bytes.len() % 4].copy_from_slice(&bytes[4 * words..]);
                    to.add(i).write(u32::from_ne_bytes(last));
                    i += 1;
                }
                while i < 8 {
                    to.add(i).write(0);
                    i += 1;
                }
            }
            block
        }

        /// The lowest word of `a·x mod p`, for the block as the number `x`.
        #[inline(always)]
        fn hash(mut self, key: *const Key) -> u32 {
            unsafe {
                mul_mod(self.0.as_mut_ptr().cast(), key.cast());
                self.0.as_ptr().cast::<u32>().read()
            }
        }
    }

    /// `*to = *from`, 32 bytes at word-aligned addresses (`U256_COPY`).
    #[cfg(target_os = "zkvm")]
    #[inline(always)]
    unsafe fn copy_word(to: *mut u32, from: *const u32) {
        unsafe {
            core::arch::asm!("syscall", inlateout("$2") 0x0101_0040 => _, in("$4") to, in("$5") from)
        }
    }

    /// `*x = *x · *y mod *(y + 8)`, 256-bit numbers (`UINT256_MUL`).  The quotient has to be
    /// below the modulus, which for `p` and `y < 2^256 - 379` it is for every `x`.
    #[cfg(target_os = "zkvm")]
    #[inline(always)]
    unsafe fn mul_mod(x: *mut u32, y: *const u32) {
        unsafe {
            core::arch::asm!("syscall", inlateout("$2") 0x0101_001d => _, in("$4") x, in("$5") y)
        }
    }

    #[cfg(not(target_os = "zkvm"))]
    unsafe fn copy_word(to: *mut u32, from: *const u32) {
        unsafe { core::ptr::copy_nonoverlapping(from, to, 8) }
    }

    #[cfg(not(target_os = "zkvm"))]
    unsafe fn mul_mod(x: *mut u32, y: *const u32) {
        let (a, b) = unsafe { (*x.cast::<[u32; 8]>(), *y.cast::<[u32; 8]>()) };
        let mut wide = [0u64; 17];
        for (i, a) in a.iter().enumerate() {
            let mut carry = 0;
            for (j, b) in b.iter().enumerate() {
                let sum = wide[i + j] + *a as u64 * *b as u64 + carry;
                wide[i + j] = sum & 0xffff_ffff;
                carry = sum >> 32;
            }
            wide[i + 8] += carry;
        }
        for _ in 0..3 {
            let mut carry = 0;
            for i in 0..8 {
                let sum = wide[i] + 189 * wide[i + 8] + carry;
                wide[i] = sum & 0xffff_ffff;
                wide[i + 8] = 0;
                carry = sum >> 32;
            }
            wide[8] = carry;
        }
        if wide[1..8] == [0xffff_ffff; 7] && wide[0] >= 0xffff_ff43 {
            wide[0] -= 0xffff_ff43;
            wide[1..8].fill(0);
        }
        for (i, word) in wide[..8].iter().enumerate() {
            unsafe { x.add(i).write(*word as u32) };
        }
    }

    /// Hashes a map key of up to 32 bytes to the low word of `a·x mod p`: `x` is the key as a
    /// little-endian number, `p` the prime `2^256 - 189` and `a` the secret of [`seed`].
    ///
    /// This is the universal hash of Carter and Wegman.  Let `x` and `y` be two keys chosen
    /// without `a`, and different modulo `p`.  `d = a·(x - y) mod p` is uniform but for a part
    /// of `2^-248` of the values, and where the low `k` bits of the two hashes agree, `d` or
    /// `d - p` is a multiple of `2^k`; so they agree with probability at most `2·2^-k`.  Whoever
    /// chooses the keys of a map does no better at filling a bucket than with twice as many
    /// random ones.  At most one other 32-byte key is equal to a key modulo `p`.
    ///
    /// hashbrown takes the bucket from the low bits of the hash, so the bound is for buckets;
    /// the control byte, the top bits of the low word, only saves comparisons.
    ///
    /// The bound is for keys that are written in one piece, as arrays of bytes and integers of
    /// ruint are; the length before them is the same for all keys of a map and shifts all the
    /// hashes.  Pieces after the first and single integers are mixed in without a claim.
    #[derive(Clone, Copy)]
    #[allow(missing_debug_implementations)]
    pub struct KeyedHasher {
        hash: u32,
    }

    /// An odd constant, for the words nothing is claimed for.
    const MIX: u32 = 0x93d7_65dd;

    impl KeyedHasher {
        #[inline(always)]
        fn block(&mut self, bytes: &[u8]) {
            self.hash =
                self.hash.wrapping_mul(MIX).wrapping_add(Block::new(bytes).hash(&raw const KEY));
        }
    }

    /// The [`BuildHasher`] of [`KeyedHasher`], with the key of [`seed`].
    #[derive(Clone, Copy, Default)]
    #[allow(missing_debug_implementations)]
    pub struct KeyedBuildHasher;

    impl BuildHasher for KeyedBuildHasher {
        type Hasher = KeyedHasher;

        #[inline(always)]
        fn build_hasher(&self) -> KeyedHasher {
            KeyedHasher { hash: 0 }
        }
    }

    impl Hasher for KeyedHasher {
        #[inline(always)]
        fn write(&mut self, bytes: &[u8]) {
            if bytes.len() <= 32 {
                self.block(bytes);
            } else {
                bytes.chunks(32).for_each(|bytes| self.block(bytes));
            }
        }

        #[inline(always)]
        fn write_u8(&mut self, i: u8) {
            self.write_u32(i as u32);
        }

        #[inline(always)]
        fn write_u16(&mut self, i: u16) {
            self.write_u32(i as u32);
        }

        #[inline(always)]
        fn write_u32(&mut self, i: u32) {
            self.hash = (self.hash.rotate_left(5) ^ i).wrapping_mul(MIX);
        }

        #[inline(always)]
        fn write_u64(&mut self, i: u64) {
            self.write_u32(i as u32);
            self.write_u32((i >> 32) as u32);
        }

        #[inline(always)]
        fn write_usize(&mut self, i: usize) {
            self.write_u32(i as u32);
        }

        #[inline(always)]
        fn finish(&self) -> u64 {
            self.hash as u64
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn random(state: &mut u64) -> u32 {
            *state ^= *state << 13;
            *state ^= *state >> 7;
            *state ^= *state << 17;
            (*state >> 16) as u32
        }

        fn hash(a: [u32; 8], x: &[u8]) -> u32 {
            Block::new(x).hash(&key(a))
        }

        /// Values of `a·x mod p` from another implementation.
        #[test]
        fn hashes_by_the_formula() {
            let a = [3, 0, 0, 0, 0, 0, 0, 0x8000_0000];
            assert_eq!(hash(a, &[]), 0);
            assert_eq!(hash(a, &[1]), 3);
            assert_eq!(hash(a, &[2]), 6 + 189);
            assert_eq!(hash([1, 0, 0, 0, 0, 0, 0, 0], &[0xff; 32]), 188);
            assert_eq!(hash([2, 0, 0, 0, 0, 0, 0, 0], &[0xff; 32]), 376);
            let mut two = [0; 20];
            two[4] = 1;
            assert_eq!(hash([7, 9, 0, 0, 0, 0, 0, 0], &two), 0);
            assert_eq!(hash([7, 9, 0, 0, 0, 0, 0, 1 << 28], &two), 189 << 28);
        }

        /// Pairs of keys that differ in one bit, in the top bits, by a carry and in swapped
        /// words: over random seeds the hashes agree in their low ten bits about as often as
        /// random values.
        #[test]
        fn no_difference_favours_a_collision() {
            let mut state = 11;
            let pairs: [([u32; 8], [u32; 8]); 6] = [
                ([0; 8], [1, 0, 0, 0, 0, 0, 0, 0]),
                ([0; 8], [0, 0, 0, 0, 0, 0, 0, 1 << 31]),
                ([0; 8], [1 << 31, 1 << 4, 0, 0, 0, 0, 0, 0]),
                ([u32::MAX, 0, 0, 0, 0, 0, 0, 0], [0, 1, 0, 0, 0, 0, 0, 0]),
                ([0, 0, 0, 0, 0, 0, 5, 9], [0, 0, 0, 0, 0, 0, 9, 5]),
                ([3; 8], [3, 3, 3, 3, 0xffff_0003, 0x10000, 3, 3]),
            ];
            for (x, y) in pairs {
                let bytes = |x: [u32; 8]| x.map(u32::to_le_bytes).concat();
                let (x, y) = (bytes(x), bytes(y));
                let mut count = 0;
                for _ in 0..1 << 18 {
                    let a = core::array::from_fn(|_| random(&mut state));
                    count += ((hash(a, &x) ^ hash(a, &y)) & 1023 == 0) as u32;
                }
                assert!((156..=356).contains(&count), "{x:?} {y:?}: {count} of 256");
            }
        }
    }
}

#[cfg(target_os = "zkvm")]
pub use keyed::{KeyedBuildHasher, KeyedHasher, SEED_BYTES, seed};
