import express from 'express';
import bcrypt from 'bcrypt';

const app = express();
app.use(express.json());

app.post('/login', async (req, res) => {
  try {
    const { user, password } = req.body;

    if (!user || !password) {
      return res.status(400).json({ message: 'Usuario y contraseña requeridos' });
    }

    const saltRounds = 10;
    const hash = await bcrypt.hash(password, saltRounds);

    res.json({
      user,
      password,
      hash
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: 'Error en el servidor' });
  }
});

app.post('/verify', async (req, res) => {
  try {
    const { user, password, hash } = req.body;

    if (!user || !password || !hash) {
      return res.status(400).json({ message: 'Datos incompletos' });
    }

    const isMatch = await bcrypt.compare(password, hash);

    if (isMatch) {
      res.json({ message: 'Acceso permitido', user });
    } else {
      res.json({ message: 'Acceso denegado' });
    }
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: 'Error en el servidor' });
  }
});

const PORT = 3000;
app.listen(PORT, () => {
  console.log(`Servidor corriendo en http://localhost:${PORT}`);
});
