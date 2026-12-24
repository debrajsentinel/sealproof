import { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';

export function CryptoSeal3D() {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [fallback, setFallback] = useState(false);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const prefersReduced =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    let renderer: THREE.WebGLRenderer | null = null;
    let rafId = 0;

    try {
      const scene = new THREE.Scene();
      const width = el.clientWidth || 380;
      const height = el.clientHeight || 380;

      const camera = new THREE.PerspectiveCamera(36, width / height, 0.1, 100);
      camera.position.set(0, 0, 6.2);

      renderer = new THREE.WebGLRenderer({
        antialias: true,
        alpha: true,
        powerPreference: 'low-power',
      });
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
      renderer.setSize(width, height);
      renderer.setClearColor(0x000000, 0);
      el.appendChild(renderer.domElement);

      const group = new THREE.Group();
      scene.add(group);

      // Outer lattice wireframe (monochrome silver)
      const outerGeo = new THREE.IcosahedronGeometry(1.75, 1);
      const outerWire = new THREE.WireframeGeometry(outerGeo);
      const outerMat = new THREE.LineBasicMaterial({
        color: 0x525252,
        transparent: true,
        opacity: 0.72,
      });
      const outerMesh = new THREE.LineSegments(outerWire, outerMat);
      group.add(outerMesh);

      // Inner signed core (crisp white octahedron)
      const coreGeo = new THREE.OctahedronGeometry(0.95, 0);
      const coreWire = new THREE.WireframeGeometry(coreGeo);
      const coreMat = new THREE.LineBasicMaterial({
        color: 0xffffff,
        transparent: true,
        opacity: 0.9,
      });
      const coreMesh = new THREE.LineSegments(coreWire, coreMat);
      group.add(coreMesh);

      // Subtle solid obsidian center to give depth
      const fillGeo = new THREE.OctahedronGeometry(0.91, 0);
      const fillMat = new THREE.MeshBasicMaterial({
        color: 0x181818,
        transparent: true,
        opacity: 0.85,
      });
      group.add(new THREE.Mesh(fillGeo, fillMat));

      // Orbiting cryptographic ring representing ByteRange / Merkle link
      const ringGeo = new THREE.TorusGeometry(2.22, 0.008, 8, 96);
      const ringMat = new THREE.MeshBasicMaterial({
        color: 0x9b9b9b,
        transparent: true,
        opacity: 0.45,
      });
      const ringMesh = new THREE.Mesh(ringGeo, ringMat);
      ringMesh.rotation.x = Math.PI / 2.3;
      ringMesh.rotation.y = Math.PI / 9;
      group.add(ringMesh);

      // Lattice node points (ML-DSA post quantum vertices)
      const posAttr = outerGeo.getAttribute('position');
      const ptsMat = new THREE.PointsMaterial({
        color: 0xffffff,
        size: 0.055,
        transparent: true,
        opacity: 0.85,
      });
      const ptsGeo = new THREE.BufferGeometry();
      ptsGeo.setAttribute('position', posAttr.clone());
      const pts = new THREE.Points(ptsGeo, ptsMat);
      group.add(pts);

      let targetX = 0.25;
      let targetY = -0.35;
      const onPointerMove = (e: PointerEvent) => {
        const rect = el.getBoundingClientRect();
        const nx = (e.clientX - rect.left) / Math.max(rect.width, 1) - 0.5;
        const ny = (e.clientY - rect.top) / Math.max(rect.height, 1) - 0.5;
        targetX = ny * 0.65;
        targetY = nx * 0.85;
      };
      el.addEventListener('pointermove', onPointerMove, { passive: true });

      const onResize = () => {
        if (!el || !renderer) return;
        const w = el.clientWidth || 380;
        const h = el.clientHeight || 380;
        camera.aspect = w / h;
        camera.updateProjectionMatrix();
        renderer.setSize(w, h);
      };
      window.addEventListener('resize', onResize, { passive: true });

      const start = performance.now();
      const renderFrame = (now: number) => {
        const elapsed = (now - start) * 0.001;
        if (!prefersReduced) {
          outerMesh.rotation.y = elapsed * 0.14;
          outerMesh.rotation.x = elapsed * 0.07;
          pts.rotation.copy(outerMesh.rotation);
          coreMesh.rotation.y = -elapsed * 0.24;
          coreMesh.rotation.z = elapsed * 0.12;
          ringMesh.rotation.z = elapsed * 0.09;
        }
        group.rotation.x += (targetX - group.rotation.x) * 0.04;
        group.rotation.y += (targetY - group.rotation.y) * 0.04;
        renderer?.render(scene, camera);
        if (!prefersReduced) {
          rafId = window.requestAnimationFrame(renderFrame);
        }
      };

      renderer.render(scene, camera);
      if (!prefersReduced) {
        rafId = window.requestAnimationFrame(renderFrame);
      }

      return () => {
        window.cancelAnimationFrame(rafId);
        el.removeEventListener('pointermove', onPointerMove);
        window.removeEventListener('resize', onResize);
        outerGeo.dispose();
        outerWire.dispose();
        outerMat.dispose();
        coreGeo.dispose();
        coreWire.dispose();
        coreMat.dispose();
        fillGeo.dispose();
        fillMat.dispose();
        ringGeo.dispose();
        ringMat.dispose();
        ptsGeo.dispose();
        ptsMat.dispose();
        if (renderer) {
          renderer.dispose();
          if (renderer.domElement.parentNode === el) {
            el.removeChild(renderer.domElement);
          }
        }
      };
    } catch {
      setFallback(true);
      if (renderer) renderer.dispose();
    }
  }, []);

  if (fallback) {
    return (
      <div
        className="w-full h-[320px] sm:h-[380px] rounded-2xl bg-[#181818] border border-[#272727] flex items-center justify-center"
        aria-label="Cryptographic seal diagram"
      >
        <svg width="160" height="160" viewBox="0 0 160 160" fill="none" aria-hidden="true">
          <polygon points="80,16 136,48 136,112 80,144 24,112 24,48" stroke="#525252" strokeWidth="1.5" />
          <polygon points="80,38 118,80 80,122 42,80" stroke="#FFFFFF" strokeWidth="1.5" />
          <circle cx="80" cy="80" r="6" fill="#FFFFFF" />
        </svg>
      </div>
    );
  }

  return (
    <div
      ref={containerRef}
      className="w-full h-[320px] sm:h-[380px] lg:h-[420px] relative select-none"
      aria-label="Interactive monochrome dual signature cryptographic lattice"
      role="img"
    />
  );
}
