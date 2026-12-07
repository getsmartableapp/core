//! The phrase's words drawn here, never spelled out to the caller — step 2 of
//! the owner's plan of 30 November 2026 ("Rust where it is needed").
//!
//! **What the screen gets is pixels.** The app hands in a sheet of glyphs —
//! the twenty-six lowercase letters, drawn by the app in its own font, which is
//! public — and the core lays a word's letters out of it into an RGBA buffer
//! the screen shows as an image. No word reaches the caller as text; the only
//! door that spells one is [`crate::kc_phrase_word_text`], for a screen
//! reader, which cannot read a picture.
//!
//! **The quiz is asked here too.** A screen that checks a person wrote the
//! phrase down asks, for three positions, which of four words is the one there.
//! The core chooses the positions, draws three decoys from the BIP-39 list,
//! shuffles, draws each option, and checks the person's picks: the caller never
//! learns which option is right, only whether all three were.
//!
//! **A split backup's paper share is kept here too** (step 2b). The share
//! [`crate::kc_slip39_backup`] makes for paper stays in this table under a
//! number: drawn word by word as the phrase is, spelled only for a screen
//! reader, and compared here with what the person types back or what the
//! clipboard holds. Its words never cross the ABI as text otherwise.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use bip39::{Language, Mnemonic};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::Refusal;
use crate::keys;

/// The longest word of the BIP-39 English list: every drawing is this many
/// cells wide, so a picture's width says nothing about the word in it.
pub(crate) const CELLS: usize = 8;

/// The characters a sheet holds glyphs for, in order.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Alphabet {
    /// The twenty-six lowercase letters, `a` to `z`: a word of either list.
    Lowercase,
    /// ASCII's ninety-four printable characters but the space, `!` to `~`: a
    /// private key's text (8c-3).
    Printable,
}

impl Alphabet {
    fn first(self) -> u8 {
        match self {
            Alphabet::Lowercase => b'a',
            Alphabet::Printable => b'!',
        }
    }

    /// How many glyphs a sheet of this alphabet holds.
    pub(crate) fn len(self) -> usize {
        match self {
            Alphabet::Lowercase => 26,
            Alphabet::Printable => 94,
        }
    }

    /// Where [c]'s glyph is on a sheet, or None for a character not in it.
    fn index(self, c: u8) -> Option<usize> {
        c.checked_sub(self.first()).map(usize::from).filter(|&i| i < self.len())
    }
}

/// A glyph cell's sides, in pixels: wide enough for a large font at a phone's
/// pixel ratio, small enough that a bad argument costs nothing.
const MAX_CELL: u16 = 256;

/// Questions in a quiz, and options in each — the app's `SeedQuiz` shape.
pub(crate) const QUESTIONS: usize = 3;
pub(crate) const OPTIONS: usize = 4;

/// The word indices of the phrase [entropy] spells, erased when dropped.
pub(crate) fn word_indices(entropy: &[u8]) -> Result<Zeroizing<Vec<u16>>, Refusal> {
    let mnemonic =
        Mnemonic::from_entropy_in(Language::English, entropy).map_err(|_| Refusal::Phrase)?;
    Ok(Zeroizing::new(mnemonic.word_indices().map(|i| i as u16).collect()))
}

/// A glyph sheet as the caller described it, checked once.
pub(crate) struct Sheet<'a> {
    glyphs: &'a [u8],
    cell_w: usize,
    cell_h: usize,
    alphabet: Alphabet,
}

impl<'a> Sheet<'a> {
    /// A sheet of the lowercase letters, for a word.
    pub(crate) fn new(glyphs: &'a [u8], cell_w: u16, cell_h: u16) -> Result<Self, Refusal> {
        Sheet::of(Alphabet::Lowercase, glyphs, cell_w, cell_h)
    }

    /// A sheet of [alphabet]'s glyphs, in its order: one cell each, a byte of
    /// coverage per pixel. A sheet of another size is [`Refusal::Argument`].
    pub(crate) fn of(
        alphabet: Alphabet,
        glyphs: &'a [u8],
        cell_w: u16,
        cell_h: u16,
    ) -> Result<Self, Refusal> {
        if cell_w == 0 || cell_h == 0 || cell_w > MAX_CELL || cell_h > MAX_CELL {
            return Err(Refusal::Argument);
        }
        let (w, h) = (usize::from(cell_w), usize::from(cell_h));
        if glyphs.len() != alphabet.len() * w * h {
            return Err(Refusal::Argument);
        }
        Ok(Sheet { glyphs, cell_w: w, cell_h: h, alphabet })
    }

    /// The RGBA buffer one drawing fills: [`CELLS`] cells wide, one high.
    pub(crate) fn picture_len(&self) -> usize {
        CELLS * self.cell_w * self.cell_h * 4
    }

    /// Draws [word] — characters of the sheet's alphabet, at most [`CELLS`] —
    /// into [out], left-aligned, in [rgba] (`0xRRGGBBAA`), its alpha scaled by
    /// each glyph pixel's coverage; every other pixel is written transparent.
    pub(crate) fn draw(&self, word: &str, rgba: u32, out: &mut [u8]) -> Result<(), Refusal> {
        if out.len() != self.picture_len() {
            return Err(Refusal::Argument);
        }
        let letters = word.as_bytes();
        if letters.len() > CELLS || !letters.iter().all(|&c| self.alphabet.index(c).is_some()) {
            return Err(Refusal::Internal);
        }
        let [r, g, b, a] = rgba.to_be_bytes();
        let row = CELLS * self.cell_w;
        let glyph_size = self.cell_w * self.cell_h;
        for y in 0..self.cell_h {
            for x in 0..row {
                let cell = x / self.cell_w;
                let coverage = match letters.get(cell) {
                    Some(&letter) => {
                        let glyph =
                            self.alphabet.index(letter).ok_or(Refusal::Internal)? * glyph_size;
                        self.glyphs[glyph + y * self.cell_w + x % self.cell_w]
                    }
                    None => 0,
                };
                let at = (y * row + x) * 4;
                if coverage == 0 {
                    out[at..at + 4].copy_from_slice(&[0, 0, 0, 0]);
                } else {
                    let alpha = (u16::from(coverage) * u16::from(a) / 255) as u8;
                    out[at..at + 4].copy_from_slice(&[r, g, b, alpha]);
                }
            }
        }
        Ok(())
    }
}

/// The English word at [index] of the BIP-39 list.
pub(crate) fn word(index: u16) -> &'static str {
    Language::English.word_list()[usize::from(index) & 0x7ff]
}

/// A uniform number below [bound] (1..=65536) from the operating system.
fn random_below(bound: u32) -> Result<u32, Refusal> {
    debug_assert!(bound > 0 && bound <= 1 << 16);
    // Rejection keeps it uniform: only values below the largest multiple of
    // [bound] that fits in 32 bits are taken.
    let limit = u32::MAX - (u32::MAX % bound);
    loop {
        let mut bytes = [0u8; 4];
        keys::fill_random(&mut bytes)?;
        let value = u32::from_le_bytes(bytes);
        if value < limit {
            return Ok(value % bound);
        }
    }
}

/// One quiz: three positions, four options each, and which option is right.
/// Erased when closed.
pub(crate) struct Quiz {
    positions: [u8; QUESTIONS],
    options: [[u16; OPTIONS]; QUESTIONS],
    answers: [u8; QUESTIONS],
}

impl Drop for Quiz {
    fn drop(&mut self) {
        self.positions.zeroize();
        for options in self.options.iter_mut() {
            options.zeroize();
        }
        self.answers.zeroize();
    }
}

impl Quiz {
    /// A quiz on the phrase whose word indices are [words]: three distinct
    /// positions, and for each the word there among three decoys from the list
    /// that are not anywhere in the phrase and not each other, shuffled.
    pub(crate) fn new(words: &[u16]) -> Result<Self, Refusal> {
        if words.len() < QUESTIONS {
            return Err(Refusal::Internal);
        }
        let mut positions = [0u8; QUESTIONS];
        let mut chosen = 0;
        while chosen < QUESTIONS {
            let p = random_below(words.len() as u32)? as u8;
            if !positions[..chosen].contains(&p) {
                positions[chosen] = p;
                chosen += 1;
            }
        }
        positions.sort_unstable();
        let mut options = [[0u16; OPTIONS]; QUESTIONS];
        let mut answers = [0u8; QUESTIONS];
        let mut used: Vec<u16> = Vec::with_capacity(QUESTIONS * (OPTIONS - 1));
        for q in 0..QUESTIONS {
            let mut set = [0u16; OPTIONS];
            set[0] = words[usize::from(positions[q])];
            let mut filled = 1;
            while filled < OPTIONS {
                let candidate = random_below(2048)? as u16;
                if !words.contains(&candidate) && !used.contains(&candidate) {
                    set[filled] = candidate;
                    used.push(candidate);
                    filled += 1;
                }
            }
            // Fisher–Yates over the four, tracking where the answer lands.
            let mut answer = 0usize;
            for i in (1..OPTIONS).rev() {
                let j = random_below(i as u32 + 1)? as usize;
                set.swap(i, j);
                if answer == i {
                    answer = j;
                } else if answer == j {
                    answer = i;
                }
            }
            options[q] = set;
            answers[q] = answer as u8;
        }
        used.zeroize();
        Ok(Quiz { positions, options, answers })
    }

    pub(crate) fn position(&self, question: u8) -> Result<u8, Refusal> {
        self.positions.get(usize::from(question)).copied().ok_or(Refusal::Argument)
    }

    pub(crate) fn option(&self, question: u8, option: u8) -> Result<u16, Refusal> {
        self.options
            .get(usize::from(question))
            .and_then(|set| set.get(usize::from(option)))
            .copied()
            .ok_or(Refusal::Argument)
    }

    /// Whether every pick is the right option. All three are compared, so the
    /// time taken does not say which was wrong.
    pub(crate) fn check(&self, picks: &[u8]) -> Result<bool, Refusal> {
        if picks.len() != QUESTIONS {
            return Err(Refusal::Argument);
        }
        let mut wrong = 0u8;
        for (pick, answer) in picks.iter().zip(self.answers.iter()) {
            wrong |= pick ^ answer;
        }
        Ok(wrong == 0)
    }
}

static QUIZZES: Mutex<BTreeMap<u64, Quiz>> = Mutex::new(BTreeMap::new());
static PAPERS: Mutex<BTreeMap<u64, Paper>> = Mutex::new(BTreeMap::new());

/// One counter for quizzes and paper shares, so that a number names one
/// thing: a quiz's number handed to a paper door is unknown there, not
/// another share.
static NEXT: AtomicU64 = AtomicU64::new(1);

/// A number never handed out before.
pub(crate) fn next_id() -> u64 {
    NEXT.fetch_add(1, Ordering::Relaxed)
}

pub(crate) fn quizzes() -> MutexGuard<'static, BTreeMap<u64, Quiz>> {
    QUIZZES.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub(crate) fn papers() -> MutexGuard<'static, BTreeMap<u64, Paper>> {
    PAPERS.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Keeps [quiz] and returns its number, never reused.
pub(crate) fn keep(quiz: Quiz) -> u64 {
    let id = next_id();
    quizzes().insert(id, quiz);
    id
}

/// Runs [ask] on quiz [id], or refuses an unknown or closed one.
pub(crate) fn with_quiz<T>(id: u64, ask: impl FnOnce(&Quiz) -> Result<T, Refusal>) -> Result<T, Refusal> {
    let table = quizzes();
    let quiz = table.get(&id).ok_or(Refusal::Handle)?;
    ask(quiz)
}

/// A split backup's paper share: its SLIP-39 words, lowercase, one space
/// apart, as [`crate::slip39::split_secret`] spells them. Erased when dropped.
pub(crate) struct Paper {
    words: Zeroizing<String>,
}

impl Paper {
    pub(crate) fn new(words: &str) -> Self {
        Paper { words: Zeroizing::new(words.to_string()) }
    }

    /// The share's words, for a check that recombines it with the others.
    pub(crate) fn words(&self) -> &str {
        &self.words
    }

    pub(crate) fn count(&self) -> usize {
        self.words.split(' ').count()
    }

    /// The word at [index], counted from 0.
    pub(crate) fn word(&self, index: u8) -> Result<&str, Refusal> {
        self.words.split(' ').nth(usize::from(index)).ok_or(Refusal::Argument)
    }

    /// Whether [typed] is this share, compared whole — the type-back's rule
    /// (`PaperShareTypeBack`): case and spacing folded, order and spelling
    /// kept. **Whole, never word by word**, and in constant time for a given
    /// length: saying which word is wrong would print a hint beside a secret.
    pub(crate) fn matches(&self, typed: &str) -> bool {
        let typed = normalise(typed);
        typed.len() == self.words.len() && bool::from(typed.as_bytes().ct_eq(self.words.as_bytes()))
    }

    /// Whether [text] holds this share anywhere, folded as [`Paper::matches`]
    /// folds it — whether a clipboard is holding it.
    pub(crate) fn found_in(&self, text: &str) -> bool {
        normalise(text).contains(self.words.as_str())
    }
}

/// [text]'s words, ASCII letters lowercased, one space apart: what the app
/// once made of them on its side, for every word a SLIP-39 list holds. Erased
/// when dropped; never longer than [text], so never moved while it is
/// written.
fn normalise(text: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(text.len()));
    for word in text.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        for c in word.chars() {
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

/// Keeps [paper] under [id], a number from [`next_id`].
pub(crate) fn keep_paper(id: u64, paper: Paper) {
    papers().insert(id, paper);
}

/// Runs [ask] on paper share [id], or refuses an unknown or closed one.
pub(crate) fn with_paper<T>(id: u64, ask: impl FnOnce(&Paper) -> Result<T, Refusal>) -> Result<T, Refusal> {
    let table = papers();
    let paper = table.get(&id).ok_or(Refusal::Handle)?;
    ask(paper)
}
