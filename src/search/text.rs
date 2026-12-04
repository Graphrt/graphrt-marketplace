//! Query and document text: normalisation, tokens and the snippet a result's `reason` quotes.
//!
//! The same normalisation is meant to run in the client and here: lower case, no punctuation, and a small table
//! that turns everyday Indonesian ("gak", "bikin", "tiap") into standard words. It only repairs the query; it
//! translates nothing.

use std::collections::HashSet;

/// Casual or abbreviated word -> standard word (empty: filler, dropped).
const SLANG: &[(&str, &str)] = &[
    ("gak", "tidak"),
    ("ga", "tidak"),
    ("nggak", "tidak"),
    ("enggak", "tidak"),
    ("tdk", "tidak"),
    ("bikin", "buat"),
    ("bikinin", "buatkan"),
    ("kasih", "beri"),
    ("kirimin", "kirim"),
    ("cariin", "cari"),
    ("tiap", "setiap"),
    ("udah", "sudah"),
    ("udh", "sudah"),
    ("sdh", "sudah"),
    ("blm", "belum"),
    ("bener", "benar"),
    ("banget", "sekali"),
    ("pake", "pakai"),
    ("cuma", "hanya"),
    ("gimana", "bagaimana"),
    ("kalo", "kalau"),
    ("klo", "kalau"),
    ("aja", "saja"),
    ("yg", "yang"),
    ("dgn", "dengan"),
    ("utk", "untuk"),
    ("krn", "karena"),
    ("bs", "bisa"),
    ("bos", "atasan"),
    ("dong", ""),
    ("nih", ""),
    ("deh", ""),
    ("sih", ""),
    ("kok", ""),
    ("tuh", ""),
];

/// Lower case, every run of non letters and digits turned into one space, slang replaced.
pub fn normalize(input: &str) -> String {
    let lowered = input.to_lowercase();
    let mut words: Vec<&str> = Vec::new();
    for word in lowered.split(|c: char| !c.is_alphanumeric()) {
        if word.is_empty() {
            continue;
        }
        match SLANG.iter().find(|(from, _)| *from == word) {
            Some((_, to)) => {
                if !to.is_empty() {
                    words.push(to);
                }
            }
            None => words.push(word),
        }
    }
    words.join(" ")
}

/// Words of a text after normalisation; one character words are noise.
pub fn tokens(text: &str) -> Vec<String> {
    normalize(text)
        .split(' ')
        .filter(|word| word.chars().count() > 1)
        .map(str::to_owned)
        .collect()
}

/// Whether `name` (a plugin's name or display name) is said in `query`, both normalised: the whole name as a run
/// of words, or written together (`google maps` for `google-maps`).
pub fn names_in(query: &str, name: &str) -> bool {
    let name = normalize(name);
    if name.chars().count() < 3 {
        return false;
    }
    let padded = format!(" {query} ");
    if padded.contains(&format!(" {name} ")) {
        return true;
    }
    let joined = name.replace(' ', "");
    joined != name && padded.contains(&format!(" {joined} "))
}

const SNIPPET_CHARS: usize = 80;

/// The part of `text` (cut at `;`, `.` and newlines) that shares the most words with the query, at most 80
/// characters.
pub fn snippet(text: &str, query_tokens: &HashSet<String>) -> String {
    let mut best: Option<(usize, &str)> = None;
    for part in text.split([';', '.', '\n']) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let overlap = tokens(part)
            .iter()
            .filter(|word| query_tokens.contains(*word))
            .count();
        if best.is_none_or(|(held, _)| overlap > held) {
            best = Some((overlap, part));
        }
    }
    let part = best.map_or(text.trim(), |(_, part)| part);
    part.chars().take(SNIPPET_CHARS).collect()
}

/// How many of the query's words a text holds.
pub fn overlap(text: &str, query_tokens: &HashSet<String>) -> usize {
    tokens(text)
        .iter()
        .collect::<HashSet<_>>()
        .iter()
        .filter(|word| query_tokens.contains(**word))
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everyday_words_become_standard_ones() {
        assert_eq!(
            normalize("Bikin laporan, TIAP pagi dong!"),
            "buat laporan setiap pagi"
        );
        assert_eq!(normalize("  gak  usah---ribet "), "tidak usah ribet");
    }

    #[test]
    fn normalising_twice_changes_nothing() {
        let once = normalize("Kasih tau gak ada gempa, nih?");
        assert_eq!(normalize(&once), once);
    }

    #[test]
    fn a_name_is_found_as_whole_words_only() {
        let query = normalize("kirim lewat google maps ke slack");
        assert!(names_in(&query, "Google Maps"));
        assert!(names_in(&query, "slack"));
        assert!(!names_in(&query, "mail"));
        assert!(names_in(&normalize("pakai googlemaps"), "google-maps"));
        assert!(!names_in(&query, "ab"));
    }

    #[test]
    fn the_snippet_is_the_best_matching_part_and_short() {
        let query: HashSet<String> = tokens("cari bisnis di maps").into_iter().collect();
        let text = "Send a message; Search places on Google Maps for a business; Export rows";
        assert_eq!(
            snippet(text, &query),
            "Search places on Google Maps for a business"
        );
        let long = "x".repeat(300);
        assert_eq!(snippet(&long, &query).chars().count(), 80);
    }
}
