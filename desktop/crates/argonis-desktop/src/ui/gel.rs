//! La matière de l'interface : un fond de marbre de céramique et des surfaces en gelée.
//!
//! Chaque carte, bouton, champ ou ligne survolée déclare sa forme (`surface`) ; un seul shader
//! (`gel.frag`) les peint toutes ensemble, par-dessous le texte et les icônes d'egui. Comme les
//! formes sont réunies en un champ de distance, deux surfaces proches se rejoignent par un col
//! arrondi, et la goutte qui suit le curseur les gonfle quand elle passe.
//!
//! Sans OpenGL assez récent (ou si le shader ne compile pas), `surface` peint un aplat arrondi à
//! la place : l'interface reste complète, sans la matière.

use std::sync::Mutex;

use eframe::egui::{self, Color32, Pos2, Rect, Vec2};
use eframe::egui_glow::{self, glow, glow::HasContext};

use super::{motion, theme};

/// Combien de formes le shader accepte par image
pub const MAX_SHAPES: usize = 48;

/// Le relief d'une surface
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Style {
    /// Une céramique en relief, qui projette une ombre : cartes, boutons
    Raised,
    /// Un creux : champs, pistes
    Inset,
    /// Une teinte à plat : survol d'une ligne, sélection
    Wash,
}

impl Style {
    fn code(self) -> f32 {
        match self {
            Style::Raised => 0.0,
            Style::Inset => 1.0,
            Style::Wash => 2.0,
        }
    }
}

#[derive(Clone, Copy)]
struct Shape {
    rect: Rect,
    clip: Rect,
    radius: f32,
    style: Style,
    alpha: f32,
    veins: f32,
    color: Color32,
    /// 0..1 : à quel point la forme s'étale vers ses voisines
    hover: f32,
}

struct Scene {
    shapes: Vec<Shape>,
    screen: Vec2,
    ppp: f32,
    time: f32,
    radius: f32,
    /// Position lissée du curseur, sa queue, et sa force (0 quand il est hors de la fenêtre)
    mouse: Pos2,
    tail: Pos2,
    strength: f32,
    calm: bool,
    /// Le shader a échoué : tout se peint à plat
    broken: bool,
}

static SCENE: Mutex<Scene> = Mutex::new(Scene {
    shapes: Vec::new(),
    screen: Vec2::ZERO,
    ppp: 1.0,
    time: 0.0,
    radius: 0.0,
    mouse: Pos2::ZERO,
    tail: Pos2::ZERO,
    strength: 0.0,
    calm: false,
    broken: false,
});

/// À appeler en premier à chaque image : remet les formes à zéro, déplace la goutte du curseur et
/// pose le fond sous tout le reste.
pub fn begin_frame(ui: &egui::Ui, window_radius: f32) {
    let ctx = ui.ctx();
    let screen = ctx.content_rect();
    let (pointer, dt, time) = ctx.input(|i| (i.pointer.hover_pos(), i.stable_dt.min(0.1), i.time));
    // `ARGONIS_MOUSE=x,y` : un curseur imposé, pour les captures
    let pointer = pointer.or_else(|| {
        let v = std::env::var("ARGONIS_MOUSE").ok()?;
        let (x, y) = v.split_once(',')?;
        Some(Pos2::new(x.trim().parse().ok()?, y.trim().parse().ok()?))
    });
    let calm = !motion::enabled();
    let broken;
    {
        let mut s = SCENE.lock().unwrap();
        s.shapes.clear();
        s.screen = screen.size();
        s.ppp = ctx.pixels_per_point();
        s.time = time as f32;
        s.radius = window_radius;
        s.calm = calm;
        broken = s.broken;
        match pointer {
            Some(p) => {
                if s.strength < 0.01 {
                    s.mouse = p;
                    s.tail = p;
                }
                let follow = if calm { 1.0 } else { 1.0 - (-dt * 26.0).exp() };
                let drag = if calm { 1.0 } else { 1.0 - (-dt * 9.0).exp() };
                let m = s.mouse;
                s.mouse = m + (p - m) * follow;
                let (mm, tt) = (s.mouse, s.tail);
                s.tail = tt + (mm - tt) * drag;
                s.strength += (1.0 - s.strength) * (1.0 - (-dt * 12.0).exp());
                // Un mouvement encore en cours : on redessine
                if (p - s.mouse).length() > 0.3 || (s.mouse - s.tail).length() > 0.3 {
                    ctx.request_repaint();
                }
            }
            None => {
                s.strength -= s.strength * (1.0 - (-dt * 8.0).exp());
            }
        }
    }
    if broken {
        ui.painter().rect_filled(screen, theme::r(window_radius as u8), theme::BG);
        return;
    }
    if !calm {
        // La dérive des bosses du fond : une trentaine d'images par seconde suffisent
        ctx.request_repaint_after(std::time::Duration::from_millis(33));
    }
    let cb = egui_glow::CallbackFn::new(paint);
    ui.painter().add(egui::PaintCallback { rect: screen, callback: std::sync::Arc::new(cb) });
}

/// Déclare une surface pour cette image. Rien n'est peint ici quand le shader tourne ; sinon un
/// aplat arrondi, à la place du relief.
pub fn surface(ui: &egui::Ui, rect: Rect, style: Style, radius: f32, color: Color32, hover: f32, lift: f32) {
    let alpha = ui.opacity();
    let clip = ui.clip_rect();
    if !rect.intersects(clip) || alpha <= 0.0 {
        return;
    }
    // Des angles nets : jamais plus de quelques pixels, quoi qu'on demande
    let radius = radius.min(8.0);
    let rect = rect.expand(lift);
    {
        let mut s = SCENE.lock().unwrap();
        if !s.broken && s.shapes.len() < MAX_SHAPES {
            let veins = match style {
                Style::Raised => 1.0,
                _ => 0.5,
            };
            s.shapes.push(Shape { rect, clip, radius: radius + lift.max(0.0), style, alpha, veins, color, hover });
            return;
        }
    }
    // Repli : un aplat
    let fill = match style {
        Style::Raised => color,
        Style::Inset => theme::FIELD,
        Style::Wash => color.gamma_multiply(0.5),
    };
    ui.painter().rect_filled(rect, radius, fill.gamma_multiply(alpha));
}

/// Un ressort qui rejoint `target` en dépassant un peu : la gelée. `id` désigne le widget.
pub fn jelly(ctx: &egui::Context, id: egui::Id, target: f32) -> f32 {
    if !motion::enabled() {
        return target;
    }
    let dt = ctx.input(|i| i.stable_dt).min(0.05);
    let (mut x, mut v): (f32, f32) = ctx.data(|d| d.get_temp(id)).unwrap_or((target, 0.0));
    // raideur et amortissement : un dépassement net, deux oscillations
    let (k, c) = (260.0, 15.0);
    let steps = 3;
    for _ in 0..steps {
        let h = dt / steps as f32;
        v += (k * (target - x) - c * v) * h;
        x += v * h;
    }
    ctx.data_mut(|d| d.insert_temp(id, (x, v)));
    if (x - target).abs() > 0.001 || v.abs() > 0.001 {
        ctx.request_repaint();
    }
    x
}

// ---- Le rendu

struct Renderer {
    program: glow::Program,
    vao: glow::VertexArray,
    vbo: glow::Buffer,
    loc: Locations,
}

struct Locations {
    screen: Option<glow::UniformLocation>,
    ppp: Option<glow::UniformLocation>,
    time: Option<glow::UniformLocation>,
    radius: Option<glow::UniformLocation>,
    count: Option<glow::UniformLocation>,
    shapes: Option<glow::UniformLocation>,
    mouse: Option<glow::UniformLocation>,
    tail: Option<glow::UniformLocation>,
    pal: Option<glow::UniformLocation>,
    calm: Option<glow::UniformLocation>,
}

static RENDERER: Mutex<Option<Renderer>> = Mutex::new(None);

const VERTEX: &str = "
in vec2 a_pos;
void main() { gl_Position = vec4(a_pos, 0.0, 1.0); }
";

fn build(gl: &glow::Context) -> Result<Renderer, String> {
    let version = egui_glow::ShaderVersion::get(gl);
    if !version.is_new_shader_interface() {
        return Err("OpenGL trop ancien pour le fond animé".into());
    }
    let header = format!(
        "{}{}",
        version.version_declaration(),
        if version.is_embedded() { "precision highp float;\nprecision highp int;\n" } else { "" }
    );
    unsafe {
        let program = gl.create_program()?;
        let mut shaders = Vec::new();
        for (kind, src) in
            [(glow::VERTEX_SHADER, VERTEX.to_string()), (glow::FRAGMENT_SHADER, include_str!("gel.frag").to_string())]
        {
            let shader = gl.create_shader(kind)?;
            gl.shader_source(shader, &format!("{header}{src}"));
            gl.compile_shader(shader);
            if !gl.get_shader_compile_status(shader) {
                let log = gl.get_shader_info_log(shader);
                gl.delete_shader(shader);
                gl.delete_program(program);
                return Err(format!("shader : {log}"));
            }
            gl.attach_shader(program, shader);
            shaders.push(shader);
        }
        gl.link_program(program);
        let ok = gl.get_program_link_status(program);
        for s in shaders {
            gl.detach_shader(program, s);
            gl.delete_shader(s);
        }
        if !ok {
            let log = gl.get_program_info_log(program);
            gl.delete_program(program);
            return Err(format!("programme : {log}"));
        }
        let vao = gl.create_vertex_array()?;
        let vbo = gl.create_buffer()?;
        gl.bind_vertex_array(Some(vao));
        gl.bind_buffer(glow::ARRAY_BUFFER, Some(vbo));
        let tri: [f32; 6] = [-1.0, -1.0, 3.0, -1.0, -1.0, 3.0];
        gl.buffer_data_u8_slice(glow::ARRAY_BUFFER, bytes_of(&tri), glow::STATIC_DRAW);
        let at = gl.get_attrib_location(program, "a_pos").ok_or("a_pos")?;
        gl.enable_vertex_attrib_array(at);
        gl.vertex_attrib_pointer_f32(at, 2, glow::FLOAT, false, 8, 0);
        gl.bind_vertex_array(None);
        gl.bind_buffer(glow::ARRAY_BUFFER, None);
        let u = |n: &str| gl.get_uniform_location(program, n);
        let loc = Locations {
            screen: u("u_screen"),
            ppp: u("u_ppp"),
            time: u("u_time"),
            radius: u("u_radius"),
            count: u("u_count"),
            shapes: u("u_s"),
            mouse: u("u_mouse"),
            tail: u("u_tail"),
            pal: u("u_pal"),
            calm: u("u_calm"),
        };
        Ok(Renderer { program, vao, vbo, loc })
    }
}

fn bytes_of(v: &[f32]) -> &[u8] {
    // SAFETY : des f32 sont de la mémoire ordinaire, alignée pour des octets
    unsafe { std::slice::from_raw_parts(v.as_ptr().cast::<u8>(), std::mem::size_of_val(v)) }
}

fn rgb(c: Color32) -> [f32; 3] {
    [c.r() as f32 / 255.0, c.g() as f32 / 255.0, c.b() as f32 / 255.0]
}

fn paint(_info: egui::PaintCallbackInfo, painter: &egui_glow::Painter) {
    let gl = painter.gl();
    let mut guard = RENDERER.lock().unwrap();
    if guard.is_none() {
        match build(gl) {
            Ok(r) => *guard = Some(r),
            Err(e) => {
                eprintln!("argonis : fond animé indisponible ({e})");
                SCENE.lock().unwrap().broken = true;
                return;
            }
        }
    }
    let Some(r) = guard.as_ref() else { return };
    let s = SCENE.lock().unwrap();
    let mut data: Vec<f32> = Vec::with_capacity(s.shapes.len() * 16);
    for sh in &s.shapes {
        let c = sh.rect.center();
        let hs = sh.rect.size() * 0.5;
        let col = rgb(sh.color);
        data.extend_from_slice(&[c.x, c.y, hs.x, hs.y]);
        data.extend_from_slice(&[sh.clip.min.x, sh.clip.min.y, sh.clip.max.x, sh.clip.max.y]);
        data.extend_from_slice(&[sh.radius, sh.style.code(), sh.alpha * (sh.color.a() as f32 / 255.0), sh.veins]);
        data.extend_from_slice(&[col[0], col[1], col[2], sh.hover]);
    }
    let pal: Vec<f32> = [theme::BG, theme::NAV, theme::MARBLE_VEIN, theme::PANEL, theme::GLOSS, theme::SHADOW]
        .iter()
        .flat_map(|c| rgb(*c))
        .collect();
    unsafe {
        gl.disable(glow::DEPTH_TEST);
        gl.disable(glow::SCISSOR_TEST);
        gl.use_program(Some(r.program));
        gl.uniform_2_f32(r.loc.screen.as_ref(), s.screen.x, s.screen.y);
        gl.uniform_1_f32(r.loc.ppp.as_ref(), s.ppp);
        gl.uniform_1_f32(r.loc.time.as_ref(), s.time);
        gl.uniform_1_f32(r.loc.radius.as_ref(), s.radius);
        gl.uniform_1_f32(r.loc.calm.as_ref(), if s.calm { 1.0 } else { 0.0 });
        gl.uniform_1_i32(r.loc.count.as_ref(), s.shapes.len() as i32);
        if !data.is_empty() {
            gl.uniform_4_f32_slice(r.loc.shapes.as_ref(), &data);
        }
        let speed = (s.mouse - s.tail).length();
        gl.uniform_4_f32(r.loc.mouse.as_ref(), s.mouse.x, s.mouse.y, 7.0 + speed.min(30.0) * 0.03, s.strength);
        gl.uniform_4_f32(r.loc.tail.as_ref(), s.tail.x, s.tail.y, 0.0, 0.0);
        gl.uniform_3_f32_slice(r.loc.pal.as_ref(), &pal);
        gl.bind_vertex_array(Some(r.vao));
        gl.draw_arrays(glow::TRIANGLES, 0, 3);
        gl.bind_vertex_array(None);
        gl.use_program(None);
    }
    let _ = r.vbo;
}
