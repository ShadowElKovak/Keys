import { sha256, normalizeAnswer, safeEqual } from './security.js';

export const PUZZLE_TYPES = [
  'odd_one_out',
  'sequence',
  'hidden_code',
  'symbol_order',
  'pattern_match',
  'emblem_match',
];

const SYMBOLS = ['◆', '●', '▲', '■', '★', '✦', '◇', '△', '▽', '☾', '☀', '⚡', '♠', '♣', '♥', '♦', '✚', '✤', '❖', '⬢', '⬣', '◈', '◉', '◎'];
const ODD_PAIRS = [
  ['◆', '◇'],
  ['●', '◉'],
  ['▲', '△'],
  ['■', '□'],
  ['★', '✦'],
  ['⬢', '⬣'],
  ['◈', '❖'],
  ['△', '▽'],
];

function randInt(min, max, rnd = Math.random) {
  return min + Math.floor(rnd() * (max - min + 1));
}

function pick(arr, rnd = Math.random) {
  return arr[Math.floor(rnd() * arr.length)];
}

function shuffle(arr, rnd = Math.random) {
  const out = [...arr];
  for (let i = out.length - 1; i > 0; i -= 1) {
    const j = Math.floor(rnd() * (i + 1));
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
}

function genOddOneOut(difficulty, rnd) {
  const size = difficulty === 'easy' ? 3 : difficulty === 'hard' ? 5 : 4;
  const [a, b] = pick(ODD_PAIRS, rnd);
  const flip = rnd() < 0.5;
  const base = flip ? b : a;
  const odd = flip ? a : b;
  const total = size * size;
  const oddIndex = randInt(0, total - 1, rnd);
  const grid = Array.from({ length: total }, (_, i) => (i === oddIndex ? odd : base));
  return {
    type: 'odd_one_out',
    difficulty,
    prompt: 'One symbol in the grid is different from the rest. Select the odd one out.',
    data: { grid, size },
    answer: String(oddIndex + 1),
  };
}

function genSequence(difficulty, rnd) {
  const sequence = [];
  let answer;
  if (difficulty === 'easy') {
    const start = randInt(2, 12, rnd);
    const step = randInt(2, 9, rnd);
    for (let i = 0; i < 5; i += 1) sequence.push(start + step * i);
    answer = start + step * 5;
  } else if (difficulty === 'medium') {
    if (rnd() < 0.5) {
      const start = randInt(2, 6, rnd);
      const factor = randInt(2, 3, rnd);
      for (let i = 0; i < 4; i += 1) sequence.push(start * factor ** i);
      answer = start * factor ** 4;
    } else {
      const start = randInt(5, 20, rnd);
      const up = randInt(3, 9, rnd);
      const down = randInt(1, 5, rnd);
      let cur = start;
      for (let i = 0; i < 5; i += 1) {
        sequence.push(cur);
        cur += i % 2 === 0 ? up : -down;
      }
      answer = cur;
    }
  } else {
    const start = randInt(1, 9, rnd);
    let diff = randInt(2, 5, rnd);
    const inc = randInt(1, 3, rnd);
    let cur = start;
    for (let i = 0; i < 5; i += 1) {
      sequence.push(cur);
      cur += diff;
      diff += inc;
    }
    answer = cur;
  }
  return {
    type: 'sequence',
    difficulty,
    prompt: 'Complete the sequence. What number comes next?',
    data: { sequence },
    answer: String(answer),
  };
}

function genHiddenCode(difficulty, rnd) {
  const len = difficulty === 'easy' ? 4 : difficulty === 'hard' ? 6 : 5;
  const letters = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const digits = '23456789';
  const lower = 'abcdefghijklmnopqrstuvwxyz';
  const code = [];
  for (let i = 0; i < len; i += 1) {
    code.push(i % 2 === 0 ? letters[randInt(0, letters.length - 1, rnd)] : digits[randInt(0, digits.length - 1, rnd)]);
  }
  let text = '';
  for (const ch of code) {
    const gaps = randInt(1, 3, rnd);
    for (let j = 0; j < gaps; j += 1) text += lower[randInt(0, lower.length - 1, rnd)];
    text += ch;
  }
  text += lower[randInt(0, 25, rnd)] + lower[randInt(0, 25, rnd)];
  return {
    type: 'hidden_code',
    difficulty,
    prompt: 'A code is hidden in the string below. Read only the uppercase letters and digits, in order, and enter the code.',
    data: { text },
    answer: code.join(''),
  };
}

function genSymbolOrder(difficulty, rnd) {
  const n = difficulty === 'easy' ? 4 : difficulty === 'hard' ? 6 : 5;
  const symbols = shuffle(SYMBOLS, rnd).slice(0, n);
  const ranks = shuffle(
    Array.from({ length: n }, (_, i) => i + 1),
    rnd,
  );
  const tiles = symbols.map((symbol, i) => ({ symbol, rank: ranks[i] }));
  const display = shuffle(tiles, rnd);
  const ordered = [...tiles].sort((x, y) => x.rank - y.rank).map((t) => t.symbol).join('');
  return {
    type: 'symbol_order',
    difficulty,
    prompt: 'Arrange the symbols in ascending order of their rank number (lowest rank first).',
    data: { tiles: display },
    answer: ordered,
  };
}

function genPatternMatch(difficulty, rnd) {
  const cycleLen = difficulty === 'easy' ? 3 : difficulty === 'hard' ? 5 : 4;
  const pool = shuffle(SYMBOLS, rnd);
  const pattern = pool.slice(0, cycleLen);
  const distractors = pool.slice(cycleLen, cycleLen + 3);
  const visible = [...pattern, ...pattern.slice(0, cycleLen - 1)];
  const answer = pattern[cycleLen - 1];
  const options = shuffle([answer, ...distractors], rnd);
  return {
    type: 'pattern_match',
    difficulty,
    prompt: 'Which symbol completes the repeating pattern?',
    data: { sequence: [...visible, '?'], options },
    answer,
  };
}

function genEmblemMatch(difficulty, rnd) {
  const size = difficulty === 'easy' ? 6 : difficulty === 'hard' ? 12 : 9;
  const pool = shuffle(SYMBOLS, rnd);
  const unique = pool.slice(0, size - 1);
  const duplicate = unique[randInt(0, unique.length - 1, rnd)];
  const grid = shuffle([...unique, duplicate], rnd);
  return {
    type: 'emblem_match',
    difficulty,
    prompt: 'Exactly one emblem appears twice in the grid. Select the emblem that appears twice.',
    data: { grid },
    answer: duplicate,
  };
}

const GENERATORS = {
  odd_one_out: genOddOneOut,
  sequence: genSequence,
  hidden_code: genHiddenCode,
  symbol_order: genSymbolOrder,
  pattern_match: genPatternMatch,
  emblem_match: genEmblemMatch,
};

export function enabledPuzzleTypes(settings) {
  const types = settings.puzzles?.types || {};
  return PUZZLE_TYPES.filter((t) => types[t] !== false);
}

export function enabledCustomPuzzles(settings) {
  const custom = settings.puzzles?.custom;
  if (!Array.isArray(custom)) return [];
  return custom.filter((c) => c && c.enabled !== false && typeof c.prompt === 'string' && c.prompt.trim() && typeof c.answer === 'string' && c.answer.trim());
}

export function puzzleAvailable(settings) {
  if (settings.puzzles?.enabled === false) return false;
  return enabledPuzzleTypes(settings).length > 0 || enabledCustomPuzzles(settings).length > 0;
}

export function generatePuzzle(settings, { type = null, difficulty = null, rnd = Math.random } = {}) {
  const builtin = enabledPuzzleTypes(settings);
  const custom = enabledCustomPuzzles(settings);
  const requestedDifficulty = ['easy', 'medium', 'hard'].includes(difficulty)
    ? difficulty
    : ['easy', 'medium', 'hard'].includes(settings.puzzles?.difficulty)
      ? settings.puzzles.difficulty
      : 'medium';

  let chosen = type;
  if (chosen === 'custom' && custom.length === 0) chosen = null;
  if (chosen && chosen !== 'custom' && (!GENERATORS[chosen] || !builtin.includes(chosen))) chosen = null;

  if (!chosen) {
    const options = [...builtin];
    if (custom.length > 0) options.push('custom');
    if (options.length === 0) options.push('odd_one_out');
    chosen = pick(options, rnd);
  }

  if (chosen === 'custom') {
    const item = pick(custom, rnd);
    return {
      type: 'custom',
      difficulty: 'custom',
      prompt: String(item.prompt).slice(0, 500),
      data: {},
      answer: String(item.answer),
    };
  }
  return GENERATORS[chosen](requestedDifficulty, rnd);
}

export function hashAnswer(answer, salt) {
  return sha256(`${salt}:${normalizeAnswer(answer)}`);
}

export function verifyAnswer(challenge, answer) {
  if (!challenge) return false;
  return safeEqual(challenge.answer_hash, hashAnswer(answer, challenge.salt));
}
