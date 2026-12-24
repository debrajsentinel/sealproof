export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      fontFamily: {
        sans: ['"Geist Sans"', '"Noto Sans Bengali"', 'system-ui', 'sans-serif'],
        mono: ['"Geist Mono"', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
      colors: {
        surface: {
          base: '#000000',
          card: '#181818',
          panel: '#1F1F1F',
          subtle: '#272727',
          strong: '#313131',
          obsidian: '#131209',
        },
        ink: {
          primary: '#FFFFFF',
          secondary: '#B3B3B3',
          muted: '#8A8A8A',
          faint: '#525252',
        },
      },
      spacing: {
        '0': '0px',
        '0.5': '2px',
        '1': '4px',
        '2': '8px',
        '3': '12px',
        '4': '16px',
        '6': '24px',
        '8': '32px',
        '10': '40px',
        '12': '48px',
        '16': '64px',
        '20': '80px',
        '24': '96px',
      },
      transitionTimingFunction: {
        seal: 'cubic-bezier(0.22, 1, 0.36, 1)',
      },
    },
  },
  plugins: [],
};
