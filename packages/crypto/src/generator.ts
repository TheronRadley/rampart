import { secureRandomInt } from './encoding.js';

const UPPERCASE = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const LOWERCASE = 'abcdefghijklmnopqrstuvwxyz';
const NUMBERS = '0123456789';
const SYMBOLS = '!@#$%^&*()-_=+[]{};:,.<>?/~';
const AMBIGUOUS = new Set(['0', 'O', 'o', '1', 'l', 'I', '|', '`', "'", '"']);

/**
 * Curated EFF-style distinct English diceware vocabulary (512 high-distinctness words, 9 bits/word).
 */
export const PASSPHRASE_WORDLIST: readonly string[] = [
  'able','acid','acorn','acre','acts','afar','aged','agent','agile','aging','agony','ahead','aide','aims','ajar','alarm',
  'album','alert','alibi','alien','align','alike','alive','alley','alloy','aloe','aloft','alone','alpha','altar','amber','amend',
  'amid','amino','ample','amuse','anchor','angel','anger','angle','ankle','annex','anvil','apart','apex','apple','apply','apron',
  'aqua','arbor','arch','arena','argue','arise','armor','aroma','array','arrow','arson','artsy','ascot','ashen','aside','askew',
  'asset','atlas','atom','attic','audio','audit','auger','avail','avenge','avian','avoid','awake','award','aware','awash','awful',
  'axial','axiom','axis','azure','bacon','badge','bagel','baggy','baked','baker','balmy','banjo','barge','baron','basic','basil',
  'basin','basis','batch','baton','bayou','beach','beady','beard','beast','begin','being','belch','belly','below','bench','berry',
  'berth','beset','bezel','bicep','bidet','bingo','biome','birch','birth','bison','black','blade','blame','blank','blast','blaze',
  'bleak','blend','bless','blimp','blind','blink','bliss','blitz','bloat','block','blond','bloom','blown','bluff','blunt','blurb',
  'blush','board','boast','bogus','boil','bold','bolt','bonus','booth','boots','borax','ripen','botch','bough','bound','boxer',
  'brace','braid','brain','brake','brand','brass','brave','brawl','bread','break','breed','brick','bride','brief','brine','bring',
  'brink','brisk','broad','broil','broke','brook','broom','broth','brown','brush','brute','buddy','buggy','bugle','build','built',
  'bulge','bulky','bunch','bunny','burly','burnt','burst','bushy','buyer','cabin','cable','cacao','cache','cacti','caddy','cadet',
  'camel','cameo','canal','candy','canoe','canon','caper','carat','cargo','carol','carry','carve','caste','catch','cause','cedar',
  'chain','chair','chalk','champ','chant','chaos','charm','chart','chase','cheap','check','cheek','cheer','chess','chest','chief',
  'child','chili','chill','chime','chimp','china','chirp','chive','choir','choke','chord','chore','chose','chuck','chump','chunk',
  'churn','cider','cigar','cinch','circa','civic','civil','claim','clamp','clang','clank','clash','clasp','class','clean','clear',
  'cleat','cleft','clerk','click','cliff','climb','cling','cloak','clock','clone','close','cloth','cloud','clout','clove','clown',
  'clubs','cluck','clue','clump','coach','coast','cobra','cocoa','coil','coin','cola','cold','colon','color','comet','comic',
  'comma','conch','condo','conic','coral','corgi','corny','couch','cough','count','court','coven','cover','covet','cowls','cozy',
  'crack','craft','cramp','crane','crank','crash','crate','crave','crawl','craze','creak','cream','credo','creed','creek','creep',
  'creme','crepe','crest','crib','cried','crisp','croak','crock','crone','crony','crook','cross','crowd','crown','crude','cruel',
  'crumb','crush','crust','cubic','cumin','cupid','curio','curly','curry','curve','cusp','cycle','cynic','dacha','daisy','dance',
  'dandy','dared','dark','darts','dash','data','dated','dawn','dealt','dean','debit','debug','debut','decal','decay','deck',
  'decor','decoy','decry','deeds','delay','delta','delve','demon','denim','dense','depot','depth','derby','desk','detox','deuce',
  'devil','diary','dicey','digit','diner','dingo','dingy','diode','dirge','disco','ditch','ditto','diver','dizzy','dock','dodge',
  'dogma','doing','doll','donor','donut','dorsal','doubt','dough','douse','dowdy','owel','downy','dozen','draft','dragon','drain',
  'drake','drama','drank','drape','drawl','drawn','dread','dream','dress','dried','drift','drill','drink','drive','droit','droll',
  'drone','drool','droop','drops',' drove','drown','drums','dryer','dryly','ducal','duchy','ducks','duct','duel','duet','duke',
  'dully','dummy','dumps','dumpy','dunce','dunes','dusk','dusty','dutch','duty','dwarf','dwell','dwelt','dying','eager','eagle',
  'early','earth','easel','eaten','eater','ebony','ebook','echo','eclat','edict','edify','eerie','egret','eight','eject','elbow',
  'elder','elect','elegy','elfin','elite','elope','elude','email','ember','emcee','emit','emote','empty','enact','endow','enema',
  'enemy','enjoy','ennui','ensue','enter','entry','envoy','epoch','epoxy','equal','equip','erase','erect','ergot','erode','error',
  'erupt','essay','ether','ethic','ethos','etude','evade','event','every','evict','evoke','exact','exalt','exam','excel','exert'
].map((w) => w.trim());

export interface CharacterGeneratorOptions {
  mode: 'characters';
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  symbols: boolean;
  avoidAmbiguous: boolean;
  excludedCharacters?: string;
}

export interface PassphraseGeneratorOptions {
  mode: 'passphrase';
  wordCount: number;
  separator: string;
  capitalizeWords: boolean;
  includeNumber: boolean;
}

export interface MemorableGeneratorOptions {
  mode: 'memorable';
  syllablePairs: number;
  includeDigits: boolean;
  includeSymbol: boolean;
}

export type PasswordGeneratorOptions =
  | CharacterGeneratorOptions
  | PassphraseGeneratorOptions
  | MemorableGeneratorOptions;

export interface GeneratedSecretResult {
  value: string;
  entropyBits: number;
  strengthLabel: 'critical' | 'weak' | 'moderate' | 'strong' | 'fortress';
  explanation: string;
}

function fisherYatesSecureShuffle<T>(arr: T[]): T[] {
  const copy = [...arr];
  for (let i = copy.length - 1; i > 0; i--) {
    const j = secureRandomInt(i + 1);
    const tmp = copy[i]!;
    copy[i] = copy[j]!;
    copy[j] = tmp;
  }
  return copy;
}

function filterPool(chars: string, avoidAmbiguous: boolean, excludedSet: Set<string>): string[] {
  const out: string[] = [];
  for (const ch of chars) {
    if (avoidAmbiguous && AMBIGUOUS.has(ch)) continue;
    if (excludedSet.has(ch)) continue;
    out.push(ch);
  }
  return out;
}

export function classifyEntropyBits(bits: number): GeneratedSecretResult['strengthLabel'] {
  if (bits < 36) return 'critical';
  if (bits < 55) return 'weak';
  if (bits < 75) return 'moderate';
  if (bits < 105) return 'strong';
  return 'fortress';
}

export function generateSecret(options: PasswordGeneratorOptions): GeneratedSecretResult {
  if (options.mode === 'characters') {
    const length = Math.max(4, Math.min(256, Math.floor(options.length)));
    const excluded = new Set((options.excludedCharacters ?? '').split(''));

    const activePools: string[][] = [];
    if (options.uppercase) activePools.push(filterPool(UPPERCASE, options.avoidAmbiguous, excluded));
    if (options.lowercase) activePools.push(filterPool(LOWERCASE, options.avoidAmbiguous, excluded));
    if (options.numbers) activePools.push(filterPool(NUMBERS, options.avoidAmbiguous, excluded));
    if (options.symbols) activePools.push(filterPool(SYMBOLS, options.avoidAmbiguous, excluded));

    const nonEmptyPools = activePools.filter((p) => p.length > 0);
    if (nonEmptyPools.length === 0) {
      throw new Error('At least one character class with remaining characters must be selected');
    }

    const combinedPool = Array.from(new Set(nonEmptyPools.flat()));
    if (combinedPool.length < 2) {
      throw new Error('Character pool must contain at least 2 distinct characters');
    }

    const chars: string[] = [];
    // Guarantee at least 1 character from each selected character class when length permits
    for (const pool of nonEmptyPools) {
      if (chars.length < length) {
        chars.push(pool[secureRandomInt(pool.length)]!);
      }
    }
    while (chars.length < length) {
      chars.push(combinedPool[secureRandomInt(combinedPool.length)]!);
    }

    const shuffled = fisherYatesSecureShuffle(chars).join('');
    const entropyBits = Math.round(length * Math.log2(combinedPool.length) * 10) / 10;
    const strengthLabel = classifyEntropyBits(entropyBits);

    return {
      value: shuffled,
      entropyBits,
      strengthLabel,
      explanation: `Generated via CSPRNG rejection sampling from a pool of ${combinedPool.length} distinct characters (${entropyBits} bits of theoretical generation entropy).`,
    };
  }

  if (options.mode === 'passphrase') {
    const wordCount = Math.max(3, Math.min(16, Math.floor(options.wordCount)));
    const separator = options.separator.slice(0, 4);
    const words: string[] = [];
    for (let i = 0; i < wordCount; i++) {
      let word = PASSPHRASE_WORDLIST[secureRandomInt(PASSPHRASE_WORDLIST.length)]!;
      if (options.capitalizeWords) {
        word = word.charAt(0).toUpperCase() + word.slice(1);
      }
      words.push(word);
    }
    let entropyBits = wordCount * Math.log2(PASSPHRASE_WORDLIST.length);
    if (options.includeNumber) {
      const targetIdx = secureRandomInt(words.length);
      const num = secureRandomInt(100);
      words[targetIdx] = `${words[targetIdx]}${num}`;
      entropyBits += Math.log2(100 * words.length);
    }
    entropyBits = Math.round(entropyBits * 10) / 10;
    const strengthLabel = classifyEntropyBits(entropyBits);
    return {
      value: words.join(separator),
      entropyBits,
      strengthLabel,
      explanation: `Diceware-style passphrase of ${wordCount} independently chosen words (${entropyBits} bits of generation entropy).`,
    };
  }

  // Memorable pronounceable CVCV chunks + digits/symbol
  const consonants = 'bcdfghjkmnpqrstvwxz';
  const vowels = 'aeiou';
  const pairs = Math.max(2, Math.min(10, Math.floor(options.syllablePairs)));
  const chunks: string[] = [];
  for (let p = 0; p < pairs; p++) {
    const c1 = consonants[secureRandomInt(consonants.length)]!;
    const v1 = vowels[secureRandomInt(vowels.length)]!;
    const c2 = consonants[secureRandomInt(consonants.length)]!;
    const v2 = vowels[secureRandomInt(vowels.length)]!;
    const raw = `${c1}${v1}${c2}${v2}`;
    chunks.push(p === 0 ? raw[0]!.toUpperCase() + raw.slice(1) : raw);
  }
  let entropyBits = pairs * (2 * Math.log2(consonants.length) + 2 * Math.log2(vowels.length));
  let suffix = '';
  if (options.includeDigits) {
    suffix += String(10 + secureRandomInt(90));
    entropyBits += Math.log2(90);
  }
  if (options.includeSymbol) {
    const safeSymbols = '!@#$%&*?';
    suffix += safeSymbols[secureRandomInt(safeSymbols.length)]!;
    entropyBits += Math.log2(safeSymbols.length);
  }
  entropyBits = Math.round(entropyBits * 10) / 10;
  return {
    value: `${chunks.join('-')}${suffix}`,
    entropyBits,
    strengthLabel: classifyEntropyBits(entropyBits),
    explanation: `Pronounceable syllable structure (${entropyBits} bits of generation entropy).`,
  };
}
