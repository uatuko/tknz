// @ts-check
import { defineConfig } from 'astro/config';

import tailwindcss from '@tailwindcss/vite';

// https://astro.build/config
export default defineConfig({
	build: {
		format: 'preserve',
	},
	outDir: '../../../.static/mockmail',
	trailingSlash: 'always',
	vite: {
		build: {
			rollupOptions: {
				output: {
					assetFileNames: () => {
						return '_a/[hash].[ext]';
					},
				},
			},
			target: 'chrome58',
		},
		plugins: [tailwindcss()],
	},
});
