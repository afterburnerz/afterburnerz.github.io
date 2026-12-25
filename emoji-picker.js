(function () {
  'use strict';

  const STYLE_ID = 'ab-emoji-styles';

  const CSS = `
.ab-emoji-picker {
  background: #101627;
  border: 1px solid #1d2942;
  border-radius: 12px;
  color: #e6ecff;
  display: flex;
  flex-direction: column;
  font: 14px/1.4 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  max-width: 360px;
  overflow: hidden;
  width: 100%;
}
.ab-emoji-picker,
.ab-emoji-picker * {
  box-sizing: border-box;
}
.ab-emoji-tabs {
  border-bottom: 1px solid #1d2942;
  display: flex;
  gap: 2px;
  overflow-x: auto;
  padding: 8px;
  scrollbar-width: thin;
}
.ab-emoji-tab {
  background: transparent;
  border: 0;
  border-radius: 8px;
  color: #8fa3c8;
  cursor: pointer;
  flex: 0 0 auto;
  font-size: 18px;
  line-height: 1;
  padding: 6px 7px;
}
.ab-emoji-tab:hover {
  background: #182238;
}
.ab-emoji-tab[aria-selected="true"] {
  background: #182238;
  box-shadow: inset 0 -2px 0 #4f7cff;
  color: #e6ecff;
}
.ab-emoji-tab:focus-visible {
  outline: 2px solid #4f7cff;
  outline-offset: -2px;
}
.ab-emoji-grid {
  display: grid;
  gap: 2px;
  grid-template-columns: repeat(auto-fill, minmax(36px, 1fr));
  max-height: 260px;
  overflow-y: auto;
  padding: 8px;
  scrollbar-color: #1d2942 transparent;
  scrollbar-width: thin;
}
.ab-emoji-btn {
  background: transparent;
  border: 0;
  border-radius: 8px;
  color: inherit;
  cursor: pointer;
  font-family: "Apple Color Emoji", "Segoe UI Emoji", "Noto Color Emoji", sans-serif;
  font-size: 22px;
  line-height: 1;
  padding: 6px 0;
  text-align: center;
}
.ab-emoji-btn:hover {
  background: #182238;
}
.ab-emoji-btn:focus-visible {
  background: #182238;
  outline: 2px solid #4f7cff;
  outline-offset: -2px;
}
.ab-emoji-grid::-webkit-scrollbar {
  width: 8px;
}
.ab-emoji-grid::-webkit-scrollbar-thumb {
  background: #1d2942;
  border-radius: 4px;
}
.ab-emoji-tabs::-webkit-scrollbar {
  height: 6px;
}
.ab-emoji-tabs::-webkit-scrollbar-thumb {
  background: #1d2942;
  border-radius: 3px;
}
`;

  const CATEGORIES = [
    {
      name: 'Smileys',
      icon: '😀',
      emojis: [
        ['😀', 'grinning face'],
        ['😃', 'grinning face with big eyes'],
        ['😄', 'grinning face with smiling eyes'],
        ['😁', 'beaming face with smiling eyes'],
        ['😆', 'grinning squinting face'],
        ['😅', 'grinning face with sweat'],
        ['🤣', 'rolling on the floor laughing'],
        ['😂', 'face with tears of joy'],
        ['🙂', 'slightly smiling face'],
        ['🙃', 'upside-down face'],
        ['😉', 'winking face'],
        ['😊', 'smiling face with smiling eyes'],
        ['😇', 'smiling face with halo'],
        ['🥰', 'smiling face with hearts'],
        ['😍', 'smiling face with heart-eyes'],
        ['🤩', 'star-struck'],
        ['😘', 'face blowing a kiss'],
        ['😋', 'face savoring food'],
        ['😜', 'winking face with tongue'],
        ['🤗', 'hugging face'],
        ['🤭', 'face with hand over mouth'],
        ['🤔', 'thinking face'],
        ['😐', 'neutral face'],
        ['😴', 'sleeping face'],
        ['😷', 'face with medical mask'],
        ['🥵', 'hot face'],
        ['🥶', 'cold face'],
        ['🤯', 'exploding head'],
        ['🥳', 'partying face'],
        ['😎', 'smiling face with sunglasses'],
        ['🤓', 'nerd face'],
        ['🥲', 'smiling face with tear'],
        ['🤨', 'face with raised eyebrow'],
        ['😑', 'expressionless face'],
        ['😶', 'face without mouth'],
        ['🫡', 'saluting face'],
        ['😏', 'smirking face'],
        ['🙄', 'face with rolling eyes'],
        ['😬', 'grimacing face'],
        ['🥱', 'yawning face'],
        ['🤒', 'face with thermometer'],
        ['🤢', 'nauseated face'],
        ['🤮', 'face vomiting'],
        ['🥴', 'woozy face'],
      ],
    },
    {
      name: 'People',
      icon: '👋',
      emojis: [
        ['👋', 'waving hand'],
        ['🤚', 'raised back of hand'],
        ['✋', 'raised hand'],
        ['🖖', 'vulcan salute'],
        ['👌', 'OK hand'],
        ['✌️', 'victory hand'],
        ['🤞', 'crossed fingers'],
        ['🤟', 'love-you gesture'],
        ['🤘', 'sign of the horns'],
        ['🤙', 'call me hand'],
        ['👈', 'backhand index pointing left'],
        ['👉', 'backhand index pointing right'],
        ['👆', 'backhand index pointing up'],
        ['👇', 'backhand index pointing down'],
        ['👍', 'thumbs up'],
        ['👎', 'thumbs down'],
        ['✊', 'raised fist'],
        ['👊', 'oncoming fist'],
        ['👏', 'clapping hands'],
        ['🙌', 'raising hands'],
        ['🤝', 'handshake'],
        ['🙏', 'folded hands'],
        ['💪', 'flexed biceps'],
        ['👀', 'eyes'],
        ['👶', 'baby'],
        ['🧑', 'person'],
        ['👩', 'woman'],
        ['👨', 'man'],
        ['👮', 'police officer'],
        ['🕵️', 'detective'],
        ['🤖', 'robot'],
        ['👽', 'alien'],
        ['💀', 'skull'],
        ['👻', 'ghost'],
        ['🤡', 'clown'],
        ['🫂', 'people hugging'],
        ['💃', 'woman dancing'],
        ['🕺', 'man dancing'],
        ['🧑‍💻', 'technologist'],
        ['🧑‍🚀', 'astronaut'],
        ['🧑‍🎨', 'artist'],
        ['🧑‍🔧', 'mechanic'],
        ['🦸', 'superhero'],
        ['🧙', 'mage'],
        ['🧛', 'vampire'],
        ['🧜', 'merperson'],
        ['👯', 'people with bunny ears'],
        ['🙇', 'person bowing'],
      ],
    },
    {
      name: 'Animals',
      icon: '🐶',
      emojis: [
        ['🐶', 'dog face'],
        ['🐱', 'cat face'],
        ['🐭', 'mouse face'],
        ['🐹', 'hamster'],
        ['🐰', 'rabbit face'],
        ['🦊', 'fox'],
        ['🐻', 'bear'],
        ['🐼', 'panda'],
        ['🐨', 'koala'],
        ['🐯', 'tiger face'],
        ['🦁', 'lion'],
        ['🐮', 'cow face'],
        ['🐷', 'pig face'],
        ['🐸', 'frog'],
        ['🐵', 'monkey face'],
        ['🐔', 'chicken'],
        ['🐧', 'penguin'],
        ['🐦', 'bird'],
        ['🦆', 'duck'],
        ['🦉', 'owl'],
        ['🦇', 'bat'],
        ['🐺', 'wolf'],
        ['🐴', 'horse face'],
        ['🦄', 'unicorn'],
        ['🐝', 'honeybee'],
        ['🦋', 'butterfly'],
        ['🐢', 'turtle'],
        ['🐍', 'snake'],
        ['🐙', 'octopus'],
        ['🦀', 'crab'],
        ['🐬', 'dolphin'],
        ['🐳', 'whale'],
        ['🦈', 'shark'],
        ['🐊', 'crocodile'],
        ['🦖', 'T-Rex'],
        ['🦕', 'sauropod'],
        ['🐘', 'elephant'],
        ['🦒', 'giraffe'],
        ['🦓', 'zebra'],
        ['🦔', 'hedgehog'],
        ['🦥', 'sloth'],
        ['🦦', 'otter'],
        ['🐓', 'rooster'],
        ['🦚', 'peacock'],
        ['🦜', 'parrot'],
        ['🐞', 'lady beetle'],
        ['🕷️', 'spider'],
      ],
    },
    {
      name: 'Food',
      icon: '🍎',
      emojis: [
        ['🍎', 'red apple'],
        ['🍊', 'tangerine'],
        ['🍋', 'lemon'],
        ['🍌', 'banana'],
        ['🍉', 'watermelon'],
        ['🍇', 'grapes'],
        ['🍓', 'strawberry'],
        ['🍒', 'cherries'],
        ['🍑', 'peach'],
        ['🍍', 'pineapple'],
        ['🥑', 'avocado'],
        ['🍅', 'tomato'],
        ['🥕', 'carrot'],
        ['🌽', 'ear of corn'],
        ['🥦', 'broccoli'],
        ['🍄', 'mushroom'],
        ['🍞', 'bread'],
        ['🥐', 'croissant'],
        ['🧀', 'cheese wedge'],
        ['🥚', 'egg'],
        ['🥞', 'pancakes'],
        ['🍔', 'hamburger'],
        ['🍟', 'french fries'],
        ['🍕', 'pizza'],
        ['🌮', 'taco'],
        ['🍜', 'steaming bowl'],
        ['🍣', 'sushi'],
        ['🍩', 'doughnut'],
        ['🍪', 'cookie'],
        ['🎂', 'birthday cake'],
        ['🍿', 'popcorn'],
        ['☕', 'hot beverage'],
        ['🍵', 'teacup'],
        ['🧋', 'bubble tea'],
        ['🍷', 'wine glass'],
        ['🥤', 'cup with straw'],
        ['🥗', 'green salad'],
        ['🍲', 'pot of food'],
        ['🍛', 'curry rice'],
        ['🍱', 'bento box'],
        ['🥟', 'dumpling'],
        ['🥠', 'fortune cookie'],
        ['🍫', 'chocolate bar'],
        ['🍬', 'candy'],
        ['🍭', 'lollipop'],
        ['🍰', 'shortcake'],
        ['🧁', 'cupcake'],
        ['🍯', 'honey pot'],
        ['🧃', 'beverage box'],
        ['🍺', 'beer mug'],
        ['🥂', 'clinking glasses'],
      ],
    },
    {
      name: 'Activities',
      icon: '⚽',
      emojis: [
        ['⚽', 'soccer ball'],
        ['🏀', 'basketball'],
        ['🏈', 'american football'],
        ['⚾', 'baseball'],
        ['🎾', 'tennis'],
        ['🏐', 'volleyball'],
        ['🎱', 'pool 8 ball'],
        ['🏓', 'ping pong'],
        ['🏸', 'badminton'],
        ['🥊', 'boxing glove'],
        ['🥋', 'martial arts uniform'],
        ['🎯', 'bullseye'],
        ['⛳', 'flag in hole'],
        ['🎣', 'fishing pole'],
        ['🎿', 'skis'],
        ['🏂', 'snowboarder'],
        ['🏋️', 'person lifting weights'],
        ['🚴', 'person biking'],
        ['🏊', 'person swimming'],
        ['🎮', 'video game'],
        ['🎲', 'game die'],
        ['🎸', 'guitar'],
        ['🎤', 'microphone'],
        ['🎧', 'headphones'],
        ['🎬', 'clapper board'],
        ['🏆', 'trophy'],
        ['🥇', 'gold medal'],
        ['🎨', 'artist palette'],
        ['🎉', 'party popper'],
        ['🎪', 'circus tent'],
        ['🎭', 'performing arts'],
        ['🖌️', 'paintbrush'],
        ['🎹', 'musical keyboard'],
        ['🥁', 'drum'],
        ['🎺', 'trumpet'],
        ['🎻', 'violin'],
        ['🎳', 'bowling'],
        ['🏹', 'bow and arrow'],
        ['🛹', 'skateboard'],
        ['🪂', 'parachute'],
        ['🏁', 'chequered flag'],
        ['🎓', 'graduation cap'],
      ],
    },
    {
      name: 'Objects',
      icon: '💡',
      emojis: [
        ['⌚', 'watch'],
        ['📱', 'mobile phone'],
        ['💻', 'laptop'],
        ['⌨️', 'keyboard'],
        ['🖥️', 'desktop computer'],
        ['💾', 'floppy disk'],
        ['📷', 'camera'],
        ['🎥', 'movie camera'],
        ['📺', 'television'],
        ['📻', 'radio'],
        ['⏰', 'alarm clock'],
        ['💡', 'light bulb'],
        ['🔦', 'flashlight'],
        ['📚', 'books'],
        ['📖', 'open book'],
        ['✏️', 'pencil'],
        ['📝', 'memo'],
        ['📌', 'pushpin'],
        ['📎', 'paperclip'],
        ['🔒', 'locked'],
        ['🔑', 'key'],
        ['🔨', 'hammer'],
        ['🧲', 'magnet'],
        ['💊', 'pill'],
        ['💰', 'money bag'],
        ['💎', 'gem stone'],
        ['🛒', 'shopping cart'],
        ['🎁', 'wrapped gift'],
        ['🚗', 'automobile'],
        ['✈️', 'airplane'],
        ['🚁', 'helicopter'],
        ['🚀', 'rocket'],
        ['🛸', 'flying saucer'],
        ['🚑', 'ambulance'],
        ['🚒', 'fire engine'],
        ['🚓', 'police car'],
        ['🏍️', 'motorcycle'],
        ['🚲', 'bicycle'],
        ['🛴', 'kick scooter'],
        ['🚂', 'locomotive'],
        ['⛵', 'sailboat'],
        ['⌛', 'hourglass done'],
        ['🔋', 'battery'],
        ['🔌', 'electric plug'],
        ['💿', 'CD'],
        ['📀', 'DVD'],
        ['📞', 'telephone receiver'],
        ['📟', 'pager'],
        ['🧭', 'compass'],
      ],
    },
    {
      name: 'Travel',
      icon: '🌍',
      emojis: [
        ['🌍', 'globe showing Europe-Africa'],
        ['🗺️', 'world map'],
        ['🧗', 'person climbing'],
        ['🏕️', 'camping'],
        ['🏖️', 'beach with umbrella'],
        ['🏝️', 'desert island'],
        ['🏔️', 'snow-capped mountain'],
        ['🌋', 'volcano'],
        ['🌅', 'sunrise'],
        ['🌃', 'night with stars'],
        ['🌉', 'bridge at night'],
        ['🗼', 'Tokyo tower'],
        ['🏰', 'castle'],
        ['🎡', 'ferris wheel'],
        ['🎢', 'roller coaster'],
        ['⛲', 'fountain'],
        ['🌐', 'globe with meridians'],
        ['🧳', 'luggage'],
        ['🎫', 'ticket'],
        ['🛂', 'passport control'],
        ['🚕', 'taxi'],
        ['🚌', 'bus'],
        ['🚊', 'tram'],
        ['🚄', 'high-speed train'],
        ['🛳️', 'passenger ship'],
        ['⛴️', 'ferry'],
        ['🗿', 'moai'],
        ['🗽', 'Statue of Liberty'],
      ],
    },
    {
      name: 'Symbols',
      icon: '❤️',
      emojis: [
        ['❤️', 'red heart'],
        ['🧡', 'orange heart'],
        ['💛', 'yellow heart'],
        ['💚', 'green heart'],
        ['💙', 'blue heart'],
        ['💜', 'purple heart'],
        ['🖤', 'black heart'],
        ['🤍', 'white heart'],
        ['💔', 'broken heart'],
        ['💯', 'hundred points'],
        ['✅', 'check mark button'],
        ['❌', 'cross mark'],
        ['❓', 'question mark'],
        ['❗', 'exclamation mark'],
        ['⚡', 'high voltage'],
        ['🔥', 'fire'],
        ['✨', 'sparkles'],
        ['🎉', 'party popper'],
        ['🎊', 'confetti ball'],
        ['🌟', 'glowing star'],
        ['⭐', 'star'],
        ['🌈', 'rainbow'],
        ['☀️', 'sun'],
        ['🌙', 'crescent moon'],
        ['⏳', 'hourglass'],
        ['♻️', 'recycling symbol'],
        ['⚠️', 'warning'],
        ['🚀', 'rocket'],
        ['🎵', 'musical note'],
        ['💤', 'zzz'],
        ['💫', 'dizzy'],
        ['💥', 'collision'],
        ['💦', 'sweat droplets'],
        ['♠️', 'spade suit'],
        ['♥️', 'heart suit'],
        ['♦️', 'diamond suit'],
        ['♣️', 'club suit'],
        ['🔴', 'red circle'],
        ['🟠', 'orange circle'],
        ['🟡', 'yellow circle'],
        ['🟢', 'green circle'],
        ['🔵', 'blue circle'],
        ['🟣', 'purple circle'],
        ['⚫', 'black circle'],
        ['⚪', 'white circle'],
        ['🔺', 'red triangle pointed up'],
      ],
    },
  ];

  let instanceCount = 0;

  class EmojiPicker {
    constructor(container, options = {}) {
      if (!container || typeof container.appendChild !== 'function') {
        throw new TypeError('EmojiPicker: container must be a DOM element');
      }
      this.container = container;
      this.onPick = typeof options.onPick === 'function' ? options.onPick : () => {};
      this._uid = `ab-emoji-${++instanceCount}`;
      this._active = 0;
      this._injectStyles();
      this._mount();
      this._select(0);
    }

    _injectStyles() {
      if (document.getElementById(STYLE_ID)) return;
      const style = document.createElement('style');
      style.id = STYLE_ID;
      style.textContent = CSS;
      document.head.appendChild(style);
    }

    _mount() {
      const root = document.createElement('div');
      root.className = 'ab-emoji-picker';

      const tabs = document.createElement('div');
      tabs.className = 'ab-emoji-tabs';
      tabs.setAttribute('role', 'tablist');
      tabs.setAttribute('aria-label', 'Emoji categories');

      CATEGORIES.forEach((category, index) => {
        const tab = document.createElement('button');
        tab.type = 'button';
        tab.className = 'ab-emoji-tab';
        tab.id = `${this._uid}-tab-${index}`;
        tab.textContent = category.icon;
        tab.title = category.name;
        tab.setAttribute('role', 'tab');
        tab.setAttribute('aria-label', category.name);
        tab.setAttribute('aria-controls', `${this._uid}-panel`);
        tab.setAttribute('aria-selected', 'false');
        tab.tabIndex = -1;
        tab.addEventListener('click', () => this._select(index));
        tabs.appendChild(tab);
      });

      tabs.addEventListener('keydown', (event) => {
        const count = CATEGORIES.length;
        let next = null;
        if (event.key === 'ArrowLeft') next = (this._active - 1 + count) % count;
        else if (event.key === 'ArrowRight') next = (this._active + 1) % count;
        else if (event.key === 'Home') next = 0;
        else if (event.key === 'End') next = count - 1;
        if (next === null) return;
        event.preventDefault();
        this._select(next);
        tabs.children[next].focus();
      });

      const panel = document.createElement('div');
      panel.className = 'ab-emoji-panel';
      panel.id = `${this._uid}-panel`;
      panel.setAttribute('role', 'tabpanel');

      const grid = document.createElement('div');
      grid.className = 'ab-emoji-grid';
      panel.appendChild(grid);

      root.append(tabs, panel);
      this.container.appendChild(root);

      this._root = root;
      this._tabs = tabs;
      this._panel = panel;
      this._grid = grid;
    }

    _select(index) {
      this._active = index;
      const category = CATEGORIES[index];
      const tabs = Array.from(this._tabs.children);

      tabs.forEach((tab, i) => {
        tab.setAttribute('aria-selected', String(i === index));
        tab.tabIndex = i === index ? 0 : -1;
      });

      this._panel.setAttribute('aria-labelledby', tabs[index].id);
      this._grid.replaceChildren(
        ...category.emojis.map(([emoji, name]) => this._createButton(emoji, name))
      );
      this._grid.scrollTop = 0;
    }

    _createButton(emoji, name) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'ab-emoji-btn';
      button.textContent = emoji;
      button.title = name;
      button.setAttribute('aria-label', name);
      button.addEventListener('click', () => this.onPick(emoji));
      return button;
    }

    destroy() {
      this._root.remove();
    }
  }

  window.EmojiPicker = EmojiPicker;
})();
