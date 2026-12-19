//! Le design system : jetons (`theme`), mouvement (`motion`), textures et traits (`fx`), icônes
//! (`icons`) et composants partagés (`widgets`). Les pages ne peignent jamais une couleur ni un
//! rayon à elles : elles les prennent ici.

#![allow(
    dead_code,
    reason = "le design system garde sa série complète de jetons et de composants, même ceux \
              qu'aucune page n'emploie encore (expect échouerait dès qu'une page les emploie tous)"
)]

pub mod atlas;
pub mod fx;
pub mod gel;
pub mod icons;
pub mod landscape;
pub mod meta;
pub mod motion;
pub mod theme;
pub mod widgets;
