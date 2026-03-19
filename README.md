# spyUSB Configuration & Setup

This guide provides instructions on how to set up the connection files and run both the backend (in a Python 3.11 virtual environment) and frontend locally.

## Automatic Setup (Windows)

We have provided batch scripts to automate this process.

1.  **Ensure MongoDB is running** on your local machine (`mongodb://localhost:27017`).
2.  **Run `setup.bat`** in this directory to automatically:
    *   Create a Python 3.11 virtual environment.
    *   Install the backend dependencies from `backend/requirements.txt`.
    *   Install the frontend dependencies using `yarn`.
3.  **Run `run.bat`** to start both the backend API and the frontend dashboard seamlessly in separate command windows.

---

## Manual Setup

If you prefer to set up the environments manually or are on a different OS, follow these detailed steps.

### 1. Prerequisites
*   **Python:** 3.11
*   **Node.js & Yarn:** Required for frontend tasks.
*   **MongoDB:** Running locally at `mongodb://localhost:27017`

### 2. Backend Setup

The backend handles the core USB monitoring and file analysis functionality.

```bash
cd backend

# Create a virtual environment using Python 3.11
python -m venv venv

# Activate the virtual environment
# On Windows:
venv\Scripts\activate
# On macOS/Linux:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Start the FastAPI server
uvicorn server:app --reload --port 8000
```

*The API will be available at `http://localhost:8000`.*

### 3. Frontend Setup

The frontend connects to the backend API via the local environment variable configured.

```bash
cd frontend

# Install dependencies
yarn install

# Start the frontend dev server
yarn start
```

*The frontend application will be available at `http://localhost:3000`.*
