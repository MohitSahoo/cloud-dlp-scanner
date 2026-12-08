import { matches } from './preview.js';
self.onmessage = ({ data }) => self.postMessage(matches(data.rules, data.sample));
