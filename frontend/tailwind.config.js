import colors from 'tailwindcss/colors';
const k = [50,100,200,300,400,500,600,700,800,900,950];
const flip = (c) => Object.fromEntries(k.map((s, i) => [s, c[k[10 - i]]]));
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: { extend: {
    colors: { slate: flip(colors.neutral), cyan: flip(colors.blue), rose: flip(colors.red),
      emerald: flip(colors.green), amber: flip(colors.amber), indigo: flip(colors.neutral), purple: flip(colors.neutral) },
    fontFamily: { sans: ['"IBM Plex Sans"', 'system-ui', 'sans-serif'] },
    borderRadius: { DEFAULT: '2px', md: '3px', lg: '3px', xl: '4px' },
  } },
  plugins: [],
};
