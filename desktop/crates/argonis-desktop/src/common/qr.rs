//! Lecture du QR code d'appairage : depuis une image (fichier, capture d'écran collée) ou
//! depuis une image brute de la webcam.

use crate::common::num;

/// Cherche un QR code contenant un lien `argonis://pair` dans une image en niveaux de gris.
pub fn decode_luma(img: &image::GrayImage) -> Option<String> {
    let mut prepared =
        rqrr::PreparedImage::prepare_from_greyscale(img.width() as usize, img.height() as usize, |x, y| {
            img.get_pixel(num::u32_of_len(x), num::u32_of_len(y))[0]
        });
    for grid in prepared.detect_grids() {
        if let Ok((_, text)) = grid.decode()
            && text.trim_start().starts_with("argonis://pair")
        {
            return Some(text.trim().to_owned());
        }
    }
    None
}

/// Décode une image quelconque. Les captures d'écran sont souvent grandes : on essaie
/// aussi une version réduite, sur laquelle la détection est plus fiable et plus rapide.
pub fn decode_image(img: &image::DynamicImage) -> Result<String, String> {
    let gray = img.to_luma8();
    if let Some(t) = decode_luma(&gray) {
        return Ok(t);
    }
    if gray.width() > 1600 {
        let small =
            image::imageops::resize(&gray, gray.width() / 2, gray.height() / 2, image::imageops::FilterType::Triangle);
        if let Some(t) = decode_luma(&small) {
            return Ok(t);
        }
    }
    Err("aucun QR code d'appairage Argonis trouvé dans l'image".into())
}

pub fn decode_file(path: &std::path::Path) -> Result<String, String> {
    let img = image::open(path).map_err(|e| format!("image illisible : {e}"))?;
    decode_image(&img)
}

/// Contenu du presse-papiers : un lien collé tel quel, ou une image (capture d'écran du QR).
pub fn from_clipboard() -> Result<String, String> {
    let mut cb = arboard::Clipboard::new().map_err(|e| format!("presse-papiers indisponible : {e}"))?;
    if let Ok(t) = cb.get_text()
        && t.trim_start().starts_with("argonis://pair")
    {
        return Ok(t.trim().to_owned());
    }
    let img = cb.get_image().map_err(|_| "le presse-papiers ne contient ni lien argonis://pair ni image".to_owned())?;
    let rgba =
        image::RgbaImage::from_raw(num::u32_of_len(img.width), num::u32_of_len(img.height), img.bytes.into_owned())
            .ok_or("image du presse-papiers illisible")?;
    decode_image(&image::DynamicImage::ImageRgba8(rgba))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_generated_qr() {
        let link = "argonis://pair?v=1&url=https%3A%2F%2Fvps1%3A8486&pin=00&code=abc&name=perso";
        let code = qrcode::QrCode::new(link.as_bytes()).unwrap();
        let img = code.render::<image::Luma<u8>>().min_dimensions(300, 300).build();
        // Un QR au milieu d'une « capture d'écran » plus grande.
        let mut canvas = image::GrayImage::from_pixel(1200, 800, image::Luma([235]));
        image::imageops::overlay(&mut canvas, &img, 400, 200);
        assert_eq!(decode_image(&image::DynamicImage::ImageLuma8(canvas)).unwrap(), link);
    }

    #[test]
    fn ignores_other_qr() {
        let code = qrcode::QrCode::new(b"https://example.org").unwrap();
        let img = code.render::<image::Luma<u8>>().min_dimensions(300, 300).build();
        assert!(decode_image(&image::DynamicImage::ImageLuma8(img)).is_err());
    }
}
