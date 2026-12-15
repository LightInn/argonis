// Le fond d'Argonis : un marbre de céramique, et les surfaces de l'interface en gelée qui fusionnent.
//
// Tout ce que l'interface a de « matière » (cartes, boutons, champs, lignes survolées) est une forme
// déclarée par l'application (`u_s`) ; le shader les réunit en un seul champ de distance à
// union lisse : deux formes proches se rejoignent par un col arrondi, comme deux gouttes. Le curseur
// est une goutte de plus. Le texte et les icônes sont peints par egui par-dessus.

uniform vec2  u_screen;      // taille de la fenêtre, en points
uniform float u_ppp;         // pixels par point
uniform float u_time;
uniform float u_radius;      // rayon des coins de la fenêtre
uniform int   u_count;
uniform vec4  u_s[4 * 48];   // par forme : centre+demi-taille / clip / rayon,style,alpha,veines / couleur
uniform vec4  u_mouse;       // x, y, rayon, force
uniform vec4  u_tail;        // x, y : la queue de la goutte (derrière le mouvement)
uniform vec3  u_pal[6];      // fond, fond profond, veine, surface, reflet, ombre
uniform float u_calm;        // 1 : mouvement réduit (rien ne bouge seul)

float hash(vec2 p) {
    p = fract(p * vec2(123.34, 456.21));
    p += dot(p, p + 45.32);
    return fract(p.x * p.y);
}
float vnoise(vec2 p) {
    vec2 i = floor(p), f = fract(p);
    f = f * f * (3.0 - 2.0 * f);
    return mix(mix(hash(i), hash(i + vec2(1.0, 0.0)), f.x),
               mix(hash(i + vec2(0.0, 1.0)), hash(i + vec2(1.0, 1.0)), f.x), f.y);
}
float fbm(vec2 p) {
    float a = 0.5, s = 0.0;
    for (int i = 0; i < 3; i++) {
        s += a * vnoise(p);
        p = p * 1.9 + vec2(17.1, 9.2);
        a *= 0.42;
    }
    return s;
}

// Le marbre : x = l'épaisseur d'une veine (0..1), y = un nuage doux (0..1)
vec2 marble(vec2 p, float t, float scale) {
    vec2 q = p * scale;
    vec2 w = vec2(fbm(q + vec2(0.0, t * 0.9)), fbm(q + vec2(5.2, 1.3) - t * 0.7));
    float n = fbm(q * 1.15 + 2.4 * w);
    float v = sin((q.x * 2.1 + q.y * 1.3) * 3.2 + n * 7.0);
    float vein = pow(1.0 - abs(v), 7.0);
    return vec2(vein, n);
}

float sdBox(vec2 p, vec2 hs, float r) {
    r = min(r, min(hs.x, hs.y));
    vec2 q = abs(p) - hs + r;
    return min(max(q.x, q.y), 0.0) + length(max(q, 0.0)) - r;
}

// Le champ des surfaces : f < 0 dedans. Renvoie f ; color = leur couleur mêlée, info = style, alpha, veines
float surfaces(vec2 p, out vec3 color, out vec3 info, float k0, bool casting) {
    float acc = 0.0;
    vec3 col = vec3(0.0);
    vec3 inf = vec3(0.0);
    float bestw = -1.0;
    float beststyle = 0.0;
    for (int i = 0; i < 48; i++) {
        if (i >= u_count) break;
        vec4 a = u_s[4 * i], c = u_s[4 * i + 1], b = u_s[4 * i + 2], d4 = u_s[4 * i + 3];
        float d = sdBox(p - a.xy, a.zw, b.x);
        vec2 ch = (c.zw - c.xy) * 0.5;
        d = max(d, sdBox(p - (c.xy + c.zw) * 0.5, ch, 0.0));
        if (casting && b.y > 0.5) continue;   // seule une surface en relief projette une ombre
        float k = k0 + max(d4.w, 0.0) * 9.0;   // une forme survolée s'étale plus loin
        float wgt = exp(-clamp(d, -60.0, 80.0) / k) * b.z;
        if (wgt > bestw) { bestw = wgt; beststyle = b.y; }
        acc += wgt;
        col += wgt * d4.rgb;
        inf += wgt * vec3(0.0, b.z, b.w);
    }
    // la goutte du curseur
    if (false && u_mouse.w > 0.01 && !casting) {
        vec2 a = u_mouse.xy, b = u_tail.xy;
        vec2 pa = p - a, ba = b - a;
        float h = clamp(dot(pa, ba) / max(dot(ba, ba), 1e-4), 0.0, 1.0);
        float d = length(pa - ba * h) - u_mouse.z * mix(1.0, 0.55, h);
        float wgt = exp(-clamp(d, -60.0, 80.0) / 11.0) * u_mouse.w;
        acc += wgt;
        col += wgt * u_pal[4];
        inf += wgt * vec3(0.0, 0.08, 0.0);
        if (wgt > bestw) { bestw = wgt; beststyle = 3.0; }
    }
    float f = -k0 * log(acc + 1e-6);
    float inv = 1.0 / (acc + 1e-6);
    color = col * inv;
    info = inf * inv;
    info.x = beststyle;
    return f;
}

// Les bosses du fond : de grosses gouttes qui dérivent très lentement, et fusionnent avec le curseur
float bumps(vec2 p, float t) {
    float acc = 0.0;
    for (int i = 0; i < 6; i++) {
        float fi = float(i);
        vec2 c = u_screen * (0.5 + 0.42 * vec2(sin(t * (0.045 + 0.011 * fi) + fi * 2.1), cos(t * (0.038 + 0.009 * fi) + fi * 1.3)));
        float r = 90.0 + 34.0 * mod(fi * 1.7, 3.0);
        acc += exp(-(length(p - c) - r) / 60.0);
    }
    if (u_mouse.w > 0.01) {
        acc += exp(-(length(p - u_mouse.xy) - u_mouse.z * 2.4) / 34.0) * u_mouse.w;
    }
    return -60.0 * log(acc + 1e-6);
}

out vec4 out_color;

void main() {
    vec2 p = vec2(gl_FragCoord.x, float(u_screen.y * u_ppp) - gl_FragCoord.y) / u_ppp;
    float t = u_time * (1.0 - u_calm);
    float aa = 0.8 / u_ppp;

    // ---- le fond : marbre
    vec2 vq = p / u_screen - 0.5;
    vec3 col = u_pal[0];
    {
        // une infection : des filaments qui rampent depuis les bords et se tendent vers le curseur
        vec2 q = p * 0.0042;
        vec2 w = vec2(fbm(q + vec2(t * 0.020, 0.0)), fbm(q + vec2(7.3, -t * 0.017)));
        float n = fbm(q * 1.5 + 3.2 * w);
        float ridge = 1.0 - abs(2.0 * n - 1.0);
        float tendril = smoothstep(0.935, 0.95, ridge);
        float slime = 0.0;
        float near = exp(-length(p - u_mouse.xy) / 300.0) * u_mouse.w;
        float spread = clamp(smoothstep(0.15, 0.75, length(vq) * 1.5) + near * 1.3, 0.0, 1.0);
        float pulse = 0.65 + 0.35 * sin(t * 0.9 + n * 14.0);
        col += u_pal[2] * (tendril * 0.15 + slime * 0.018) * spread * pulse;
        col = mix(col, u_pal[1], smoothstep(0.3, 0.9, n) * 0.5);
    }
    // une vignette froide
    col *= 1.0 - 0.35 * dot(vq, vq);

    // ---- les surfaces
    vec3 sc, si;
    float f = surfaces(p, sc, si, 1.0, false);
    vec3 sc2, si2;
    float fs = surfaces(p + vec2(0.0, 5.0), sc2, si2, 1.5, true);
    float shadow = (1.0 - smoothstep(-6.0, 14.0, fs)) * 0.0;
    col = mix(col, u_pal[5], shadow * step(0.0, f + 2.0));
    float inside = 1.0 - smoothstep(-aa, aa, f);
    if (inside > 0.001) {
        vec2 g = vec2(dFdx(f), -dFdy(f));
        vec2 n2 = normalize(g + 1e-5);
        float edge = 1.0 - smoothstep(0.0, 3.0, -f);
        vec3 n = normalize(vec3(n2 * edge * 0.95, 1.0));
        vec3 L = normalize(vec3(-0.5, -0.7, 0.8));
        float diff = clamp(dot(n, L), 0.0, 1.0);
        float spec = pow(clamp(dot(reflect(-L, n), vec3(0.0, 0.0, 1.0)), 0.0, 1.0), 18.0);
        // le marbre de la surface : plus fin et plus discret que celui du fond
        vec2 ms = marble(p + 40.0, t * 0.01, 0.0036);
        vec3 base = sc;
        base = mix(base, u_pal[3], 0.0);
        base = mix(base, u_pal[2], 0.0 * si.z * (0.35 + ms.y));
        base *= 0.94 + 0.12 * (ms.y - 0.5);
        float kind = si.x;
        vec3 lit;
        if (kind > 0.5 && kind < 1.5) {
            // en creux : l'ombre vient du haut, le fond remonte en bas
            float up = clamp(dot(n2, vec2(0.45, 0.85)), 0.0, 1.0);
            lit = base * (1.0 - 0.38 * edge * up) + u_pal[4] * 0.05 * edge * (1.0 - up);
        } else if (kind > 1.5 && kind < 2.5) {
            lit = base * (0.95 + 0.12 * diff);
        } else if (kind > 2.5) {
            lit = base + u_pal[4] * 0.06;
        } else {
            lit = base * (0.92 + 0.14 * diff) + u_pal[4] * (spec * 0.04 + edge * 0.02);
        }
        // un reflet qui suit le curseur
        vec2 dm = p - u_mouse.xy;
        float sheen = exp(-dot(dm, dm) / (2.0 * 110.0 * 110.0)) * u_mouse.w;
        
        // le bord, fin et clair
        float rim = smoothstep(1.3, 0.0, -f);
        lit += u_pal[4] * 0.16 * rim * (kind < 0.5 ? 1.0 : 0.0) * (0.4 + 0.6 * diff);
        float alpha = clamp(si.y, 0.0, 1.0);
        col = mix(col, lit, inside * alpha);
    }

    // ---- la fenêtre : coins arrondis, filet clair
    float wd = sdBox(p - u_screen * 0.5, u_screen * 0.5, u_radius);
    float wa = 1.0 - smoothstep(-aa, aa, wd);
    col = mix(col, u_pal[4], smoothstep(-1.4, -0.2, wd) * 0.10);
    out_color = vec4(col * wa, wa);
}
