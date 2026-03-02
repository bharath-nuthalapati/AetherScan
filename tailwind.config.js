/** @type {import('tailwindcss').Config} */
module.exports = {
    content: [
      "./auditor/templates/**/*.html",
      "./auditor/static/**/*.js"
    ],
    darkMode: 'class',
    theme: {
        extend: {
            fontFamily: {
                sans: ['Inter', 'sans-serif'],
                mono: ['JetBrains Mono', 'monospace'],
            },
            colors: {
                space: {
                    950: '#0b0c15', 
                    900: '#131620', 
                    800: '#1f2433', 
                    700: '#2d3345', 
                },
                accent: {
                    500: '#3b82f6', 
                    600: '#2563eb', 
                    glow: 'rgba(59, 130, 246, 0.5)'
                }
            },
            backgroundImage: {
                'gradient-radial': 'radial-gradient(var(--tw-gradient-stops))',
                'hero-glow': 'conic-gradient(from 180deg at 50% 50%, #1e1e2e 0deg, #131620 180deg, #1e1e2e 360deg)',
            },
            animation: {
                'fade-in': 'fadeIn 0.5s ease-out forwards',
                'slide-in': 'slideIn 0.3s ease-out forwards',
            },
            keyframes: {
                fadeIn: {
                    '0%': { opacity: '0', transform: 'translateY(10px)' },
                    '100%': { opacity: '1', transform: 'translateY(0)' },
                },
                slideIn: {
                    '0%': { transform: 'translateX(-100%)' },
                    '100%': { transform: 'translateX(0)' },
                }
            }
        }
    },
    plugins: [],
}
