//! What a person types for a phrase or a share, kept here — step 3 of the
//! owner's plan of 30 November 2026 ("Rust where it is needed").
//!
//! **The app's keyboard sends keys, not text.** The app draws its own
//! keyboard — no system keyboard, nothing for one to learn — and each key it
//! sends is one letter, a space or a deletion, added here to an entry the app
//! knows only by its number. What the app gets back is what is already on the
//! glass: how many words there are, which of them are not on the list, and
//! pictures of each word and of the list's words that begin as the one being
//! typed does. A word is spelled as text only for a screen reader, which
//! cannot read a picture.
//!
//! **A paste comes here whole.** The clipboard's text crosses the app once,
//! as the platform hands it over, and is folded and kept here; the app is
//! told only whether it was words.
//!
//! **An entry holds at most [`MAX_TEXT`] bytes and never grows**: its buffer
//! is reserved when it is made, so no reallocation leaves a copy of what was
//! typed behind, and a deleted letter is written over before it is let go.
//!
//! **A private key is typed here too** (8c-3, [`List::Key`]): no list and no
//! words, any printable ASCII character but the space, at most
//! [`MAX_KEY_TEXT`] of them. The screen gets the key's length and pictures
//! of it eight characters at a time, and [`crate::key_text`] reads it as a
//! key in the form the network's wallets export.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

use bip39::Language;
use zeroize::{Zeroize, Zeroizing};

use crate::Refusal;
use crate::slip39_wordlist;
use crate::words::{Alphabet, CELLS, next_id};

/// The most words either list's longest form has: a SLIP-39 share of a
/// twenty-four-word phrase.
const MAX_WORDS: usize = 33;

/// The most bytes an entry holds: [`MAX_WORDS`] words of [`CELLS`] letters,
/// a space after each.
pub(crate) const MAX_TEXT: usize = MAX_WORDS * (CELLS + 1);

/// The most characters a key entry holds: the longest form a released
/// network's wallets export a key in is a Solana keypair as a JSON list of 64
/// numbers, 257 characters without spaces; an extended key, refused by name,
/// is 111.
pub(crate) const MAX_KEY_TEXT: usize = 320;

/// How many characters of a key one picture shows: a drawing's cells.
pub(crate) const KEY_CHUNK: usize = CELLS;

/// The most words a suggestion row offers.
pub(crate) const MAX_SUGGESTIONS: usize = 4;

/// The key that deletes: ASCII backspace.
pub(crate) const BACKSPACE: u8 = 0x08;

/// What a word typed so far is.
pub(crate) const WORD_TYPING: u8 = 0;
pub(crate) const WORD_ON_LIST: u8 = 1;
pub(crate) const WORD_NOT_ON_LIST: u8 = 2;

/// The list an entry's words come from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum List {
    /// BIP-39's English list: a recovery phrase.
    Bip39,
    /// SLIP-39's list: a share of a split backup.
    Slip39,
    /// No list: a private key's text, printable ASCII (8c-3).
    Key,
}

impl List {
    /// The list a caller names: 1 BIP-39, 2 SLIP-39, 3 a key.
    pub(crate) fn from_code(code: u8) -> Result<Self, Refusal> {
        match code {
            1 => Ok(List::Bip39),
            2 => Ok(List::Slip39),
            3 => Ok(List::Key),
            _ => Err(Refusal::Argument),
        }
    }

    /// The characters a picture of the entry's text is drawn from.
    pub(crate) fn alphabet(self) -> Alphabet {
        match self {
            List::Bip39 | List::Slip39 => Alphabet::Lowercase,
            List::Key => Alphabet::Printable,
        }
    }

    /// The bytes an entry for this list reserves, and never goes past.
    fn capacity(self) -> usize {
        match self {
            List::Bip39 | List::Slip39 => MAX_TEXT,
            List::Key => MAX_KEY_TEXT,
        }
    }

    /// The list's words, in alphabetical order (both lists are; the tests pin
    /// it), so a prefix's words are one run of it. A key has none.
    pub(crate) fn words(self) -> &'static [&'static str] {
        match self {
            List::Bip39 => Language::English.word_list(),
            List::Slip39 => &slip39_wordlist::WORDS,
            List::Key => &[],
        }
    }

    /// The most words an entry for this list takes: twenty-four for a phrase,
    /// thirty-three for a share.
    fn max_words(self) -> usize {
        match self {
            List::Bip39 => 24,
            List::Slip39 => MAX_WORDS,
            List::Key => 0,
        }
    }

    fn holds(self, word: &str) -> bool {
        self.words().binary_search(&word).is_ok()
    }

    /// The run of the list's words that begin with [prefix].
    fn starting_with(self, prefix: &str) -> &'static [&'static str] {
        let words = self.words();
        let from = words.partition_point(|w| *w < prefix);
        let to = from + words[from..].partition_point(|w| w.starts_with(prefix));
        &words[from..to]
    }
}

/// What has been typed: lowercase ASCII letters, one space after each word
/// that is finished, never a leading space, never two together — or for a
/// key, printable ASCII characters and no space at all. Erased when dropped,
/// whole capacity included.
pub(crate) struct Entry {
    list: List,
    text: Zeroizing<Vec<u8>>,
}

impl Entry {
    pub(crate) fn new(list: List) -> Self {
        Entry { list, text: Zeroizing::new(Vec::with_capacity(list.capacity())) }
    }

    fn as_str(&self) -> &str {
        // Only printable ASCII is ever put in.
        std::str::from_utf8(&self.text).unwrap_or("")
    }

    /// What the entry holds, as typed — for a key entry, the text
    /// [`crate::key_text`] reads.
    pub(crate) fn text(&self) -> &[u8] {
        &self.text
    }

    /// How many bytes the entry holds: a key's characters, which the screen
    /// shows as as many dots.
    pub(crate) fn len(&self) -> usize {
        self.text.len()
    }

    /// Whether the last word is still being typed: no space after it yet. A
    /// key has no words.
    fn typing(&self) -> bool {
        self.list != List::Key && self.text.last().is_some_and(|&b| b != b' ')
    }

    /// The letters of the word being typed, or nothing.
    fn partial(&self) -> &str {
        if !self.typing() {
            return "";
        }
        let s = self.as_str();
        let start = s.rfind(' ').map_or(0, |i| i + 1);
        &s[start..]
    }

    /// How many words there are, the one being typed among them; for a key,
    /// how many pieces of [`KEY_CHUNK`] characters, the last perhaps shorter.
    pub(crate) fn count(&self) -> usize {
        if self.list == List::Key {
            return self.text.len().div_ceil(KEY_CHUNK);
        }
        self.as_str().split(' ').filter(|w| !w.is_empty()).count()
    }

    /// Word [index], counted from 0; for a key, piece [index].
    pub(crate) fn word(&self, index: u8) -> Result<&str, Refusal> {
        if self.list == List::Key {
            let start = usize::from(index) * KEY_CHUNK;
            if start >= self.text.len() {
                return Err(Refusal::Argument);
            }
            let end = (start + KEY_CHUNK).min(self.text.len());
            return Ok(&self.as_str()[start..end]);
        }
        self.as_str()
            .split(' ')
            .filter(|w| !w.is_empty())
            .nth(usize::from(index))
            .ok_or(Refusal::Argument)
    }

    /// [`WORD_ON_LIST`] for a word on the list; [`WORD_NOT_ON_LIST`] for a
    /// finished word that is not, or one being typed that no word on the list
    /// begins with; [`WORD_TYPING`] for one being typed that some word does.
    /// A key's piece is [`WORD_ON_LIST`] — nothing to mark: whether the text
    /// is a key is said when it is read.
    pub(crate) fn word_state(&self, index: u8) -> Result<u8, Refusal> {
        let word = self.word(index)?;
        if self.list == List::Key {
            return Ok(WORD_ON_LIST);
        }
        if self.list.holds(word) {
            return Ok(WORD_ON_LIST);
        }
        let last = usize::from(index) + 1 == self.count();
        if last && self.typing() && !self.list.starting_with(word).is_empty() {
            return Ok(WORD_TYPING);
        }
        Ok(WORD_NOT_ON_LIST)
    }

    /// Adds one key: a letter `a`–`z`, a space that finishes the word being
    /// typed, or [`BACKSPACE`]. A letter past [`CELLS`] in a word, or a word
    /// past the list's most, is refused and changes nothing; a space with no
    /// word to finish changes nothing. A key entry: see [`Entry::key_char`].
    pub(crate) fn key(&mut self, key: u8) -> Result<(), Refusal> {
        if self.list == List::Key {
            return self.key_char(key);
        }
        match key {
            b'a'..=b'z' => {
                if self.typing() {
                    if self.partial().len() >= CELLS {
                        return Err(Refusal::Argument);
                    }
                } else if self.count() >= self.list.max_words() {
                    return Err(Refusal::Argument);
                }
                self.push(key)
            }
            b' ' => {
                if self.typing() {
                    self.push(b' ')
                } else {
                    Ok(())
                }
            }
            BACKSPACE => {
                self.pop();
                Ok(())
            }
            _ => Err(Refusal::Argument),
        }
    }

    /// A key entry's key: a printable ASCII character but the space, `!` to
    /// `~`, or [`BACKSPACE`]. A character past [`MAX_KEY_TEXT`] is refused and
    /// changes nothing; a space changes nothing — a key has none, and a paste
    /// drops them.
    fn key_char(&mut self, key: u8) -> Result<(), Refusal> {
        match key {
            0x21..=0x7E => {
                if self.text.len() >= MAX_KEY_TEXT {
                    return Err(Refusal::Argument);
                }
                self.push(key)
            }
            b' ' => Ok(()),
            BACKSPACE => {
                self.pop();
                Ok(())
            }
            _ => Err(Refusal::Argument),
        }
    }

    fn push(&mut self, byte: u8) -> Result<(), Refusal> {
        // Never past what was reserved: the buffer does not move.
        if self.text.len() >= self.text.capacity() {
            return Err(Refusal::Internal);
        }
        self.text.push(byte);
        Ok(())
    }

    /// Takes the last byte away, writing over where it was.
    fn pop(&mut self) {
        if let Some(last) = self.text.len().checked_sub(1) {
            self.text[last] = 0;
            self.text.truncate(last);
        }
    }

    /// Replaces what was typed with [pasted], folded: ASCII letters
    /// lowercased, white space and the en dash some keyboards put between
    /// words read as one space, each word finished. Anything else — a digit, a
    /// mark, a letter outside ASCII — refuses the whole paste and changes
    /// nothing; so do a word longer than [`CELLS`] and more words than the
    /// list's most.
    ///
    /// A key entry takes printable ASCII as it is and drops white space and
    /// the byte-order mark wherever they are — a key copied across a line
    /// break, or with a space after it; a letter outside ASCII, a control
    /// character or more than [`MAX_KEY_TEXT`] characters refuse the whole
    /// paste, and the entry is as it was.
    pub(crate) fn paste(&mut self, pasted: &[u8]) -> Result<(), Refusal> {
        let pasted = std::str::from_utf8(pasted).map_err(|_| Refusal::Argument)?;
        let mut next = Entry::new(self.list);
        if self.list == List::Key {
            for c in pasted.chars() {
                if c.is_ascii_graphic() {
                    next.key_char(c as u8)?;
                } else if !(c.is_whitespace() || c == '\u{FEFF}') {
                    return Err(Refusal::Argument);
                }
            }
            *self = next;
            return Ok(());
        }
        for c in pasted.chars() {
            if c.is_ascii_alphabetic() {
                next.key(c.to_ascii_lowercase() as u8)?;
            } else if c.is_whitespace() || c == '\u{FEFF}' || c == '\u{2013}' {
                next.key(b' ')?;
            } else {
                return Err(Refusal::Argument);
            }
        }
        next.key(b' ')?;
        // The old text is erased as it is dropped.
        *self = next;
        Ok(())
    }

    /// Lets go of everything typed, writing over it.
    pub(crate) fn clear(&mut self) {
        self.text.zeroize();
    }

    /// The list's words that begin with the word being typed, at most
    /// [`MAX_SUGGESTIONS`], in the list's order; none until a letter is typed,
    /// and none for a key.
    pub(crate) fn suggestions(&self) -> &'static [&'static str] {
        let partial = self.partial();
        if partial.is_empty() {
            return &[];
        }
        let run = self.list.starting_with(partial);
        &run[..run.len().min(MAX_SUGGESTIONS)]
    }

    /// Suggestion [index] of [`Entry::suggestions`].
    pub(crate) fn suggestion(&self, index: u8) -> Result<&'static str, Refusal> {
        self.suggestions().get(usize::from(index)).copied().ok_or(Refusal::Argument)
    }

    /// Puts suggestion [index] in place of the word being typed, and finishes
    /// it.
    pub(crate) fn take_suggestion(&mut self, index: u8) -> Result<(), Refusal> {
        let word = self.suggestion(index)?;
        let typed = self.partial().len();
        for _ in 0..typed {
            self.pop();
        }
        for &b in word.as_bytes() {
            self.push(b)?;
        }
        self.push(b' ')
    }

    /// The words, one space apart, nothing after the last — the form every
    /// door writes a phrase in.
    pub(crate) fn words(&self) -> &str {
        self.as_str().trim_end_matches(' ')
    }

    pub(crate) fn list(&self) -> List {
        self.list
    }

    /// Where the buffer is and how much it holds — for the test that it never
    /// moves.
    #[cfg(test)]
    pub(crate) fn buffer(&self) -> (*const u8, usize) {
        (self.text.as_ptr(), self.text.capacity())
    }

    /// The [n] bytes just past what the entry holds — for the test that a
    /// letter taken back is written over. Only bytes once written may be
    /// asked for: the buffer never moves, so they are still there.
    #[cfg(test)]
    pub(crate) fn past_end(&mut self, n: usize) -> Vec<u8> {
        self.text.spare_capacity_mut()[..n]
            .iter()
            // SAFETY: the caller asks only for bytes written before.
            .map(|b| unsafe { b.assume_init() })
            .collect()
    }
}

static ENTRIES: Mutex<BTreeMap<u64, Entry>> = Mutex::new(BTreeMap::new());

pub(crate) fn entries() -> MutexGuard<'static, BTreeMap<u64, Entry>> {
    ENTRIES.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Keeps [entry] and returns its number — from the counter quizzes and paper
/// shares are numbered by, so a number names one thing.
pub(crate) fn keep_entry(entry: Entry) -> u64 {
    let id = next_id();
    entries().insert(id, entry);
    id
}

/// Runs [ask] on entry [id], or refuses an unknown or closed one.
pub(crate) fn with_entry<T>(id: u64, ask: impl FnOnce(&Entry) -> Result<T, Refusal>) -> Result<T, Refusal> {
    let table = entries();
    let entry = table.get(&id).ok_or(Refusal::Handle)?;
    ask(entry)
}

/// The words entry [id] holds, copied out and erased when dropped — for work
/// done with the entries' lock let go: a restore's Argon2id, which would
/// otherwise hold up every key and picture the screen asks for, or a
/// comparison under another table's lock, which would otherwise take two
/// locks in an order [`crate::kc_close_all`] does not. An entry from another
/// list than [list] is [`Refusal::Kind`].
pub(crate) fn words_of(id: u64, list: List) -> Result<Zeroizing<String>, Refusal> {
    with_entry(id, |e| {
        if e.list() != list {
            return Err(Refusal::Kind);
        }
        let words = e.words();
        let mut copy = Zeroizing::new(String::with_capacity(words.len()));
        copy.push_str(words);
        Ok(copy)
    })
}

/// Runs [change] on entry [id], or refuses an unknown or closed one.
pub(crate) fn with_entry_mut<T>(
    id: u64,
    change: impl FnOnce(&mut Entry) -> Result<T, Refusal>,
) -> Result<T, Refusal> {
    let mut table = entries();
    let entry = table.get_mut(&id).ok_or(Refusal::Handle)?;
    change(entry)
}
