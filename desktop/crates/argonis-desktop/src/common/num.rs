//! Conversions numériques. Les `as` du programme vivent ici, chacun avec ce qu'il garantit :
//! ailleurs, une conversion passe par l'une de ces fonctions, ou par `From` / `try_from`.
//!
//! Rust définit `as` d'un flottant vers un entier comme saturant (NaN donne 0, une valeur
//! hors bornes donne la borne) : ces conversions ne peuvent ni paniquer ni produire de valeur
//! indéfinie, seulement arrondir ou saturer.

/// Un compte ou un index en flottant, pour placer et mesurer à l'écran. Exact jusqu'à 2^24
/// (seize millions) : aucune liste affichée n'en approche.
#[must_use]
#[expect(clippy::cast_precision_loss, reason = "exact jusqu'à 2^24, bien au-delà de ce qu'un écran affiche")]
pub const fn f32_of(n: usize) -> f32 {
    n as f32
}

/// Un entier de 32 bits en flottant (compteurs, nombres de failles), exact jusqu'à 2^24
#[must_use]
#[expect(clippy::cast_precision_loss, reason = "exact jusqu'à 2^24, bien au-delà des compteurs affichés")]
pub const fn f32_of_u32(n: u32) -> f32 {
    n as f32
}

/// Un calcul en double précision (temps, fractions) ramené en simple précision pour l'affichage
#[must_use]
#[expect(clippy::cast_possible_truncation, reason = "l'affichage n'a besoin que de la simple précision")]
pub const fn f32_of_f64(x: f64) -> f32 {
    x as f32
}

/// Un compte ou un index en double précision, exact jusqu'à 2^53
#[must_use]
#[expect(clippy::cast_precision_loss, reason = "exact jusqu'à 2^53")]
pub const fn f64_of(n: usize) -> f64 {
    n as f64
}

/// Un entier de 64 bits (millisecondes, octets) en double précision, exact jusqu'à 2^53
#[must_use]
#[expect(clippy::cast_precision_loss, reason = "exact jusqu'à 2^53, soit 285 000 ans en millisecondes")]
pub const fn f64_of_u64(n: u64) -> f64 {
    n as f64
}

/// Un flottant en compte ou en index : partie entière, 0 si négatif ou NaN, saturé en haut
#[must_use]
#[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss, reason = "`as` sature : 0 si négatif ou NaN")]
pub const fn usize_of(x: f32) -> usize {
    x as usize
}

/// Un flottant en entier non signé de 32 bits : partie entière, 0 si négatif ou NaN, saturé
#[must_use]
#[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss, reason = "`as` sature : 0 si négatif ou NaN")]
pub const fn u32_of(x: f32) -> u32 {
    x as u32
}

/// Un flottant en octet (canal de couleur, opacité, rayon) : partie entière, saturé à 0..255
#[must_use]
#[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss, reason = "`as` sature à 0..255")]
pub const fn u8_of(x: f32) -> u8 {
    x as u8
}

/// Un flottant en marge egui (`i8`, en points) : partie entière, saturé à -128..127
#[must_use]
#[expect(clippy::cast_possible_truncation, reason = "`as` sature à -128..127, les marges de l'interface sont petites")]
pub const fn i8_of(x: f32) -> i8 {
    x as i8
}

/// Un flottant en double précision en entier signé : partie entière, saturé, 0 si NaN
#[must_use]
#[expect(clippy::cast_possible_truncation, reason = "`as` sature, 0 si NaN")]
pub const fn i64_of(x: f64) -> i64 {
    x as i64
}

/// Un compte en entier de 32 bits, saturé
#[must_use]
pub fn u32_of_len(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Des secondes (depuis 1970) en entier signé, saturé
#[must_use]
pub fn i64_of_u64(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// Un entier signé en index, 0 si négatif
#[must_use]
pub fn usize_of_i64(n: i64) -> usize {
    usize::try_from(n).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saturates() {
        assert_eq!(u8_of(300.0), 255);
        assert_eq!(u8_of(-3.0), 0);
        assert_eq!(usize_of(f32::NAN), 0);
        assert_eq!(i8_of(500.0), 127);
        assert_eq!(usize_of_i64(-4), 0);
        assert_eq!(u32_of_len(usize::MAX), u32::MAX);
    }
}
