import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import jwt from "jsonwebtoken";
import { MongoClient, ServerApiVersion, ObjectId } from "mongodb";

dotenv.config();

const app = express();
const port = process.env.PORT || 5000;

app.use(
  cors({
    origin: ["http://localhost:3000"],
    credentials: true,
  })
);
app.use(express.json());

let db;
let usersCollection;
let menuItemsCollection;
let ordersCollection;
let transactionsCollection;

const uri = process.env.MONGO_URI;

async function connectDB() {
  if (!uri || uri.includes("your_mongodb_atlas_uri_here")) {
    console.log("Please add a valid MONGO_URI in pizzahub-server/.env");
    return;
  }

  const client = new MongoClient(uri, {
    serverApi: {
      version: ServerApiVersion.v1,
      strict: true,
      deprecationErrors: true,
    },
  });

  await client.connect();
  db = client.db("pizzahubDB");
  usersCollection = db.collection("users");
  menuItemsCollection = db.collection("menuItems");
  ordersCollection = db.collection("orders");
  transactionsCollection = db.collection("transactions");
  console.log("Connected to MongoDB (pizzahubDB) successfully!");
}

connectDB().catch((err) => {
  console.error("MongoDB connection error:", err.message);
});

function createToken(user) {
  return jwt.sign(
    {
      userId: user._id.toString(),
      email: user.email,
      role: user.role,
    },
    process.env.JWT_SECRET || "pizzahub_fallback_secret",
    { expiresIn: "7d" }
  );
}

// Middleware: Verify JWT & check if user is blocked
export async function verifyToken(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({ message: "Unauthorized: Token missing" });
  }

  const token = authHeader.split(" ")[1];
  try {
    const decoded = jwt.verify(
      token,
      process.env.JWT_SECRET || "pizzahub_fallback_secret"
    );

    if (usersCollection) {
      const dbUser = await usersCollection.findOne({
        _id: new ObjectId(decoded.userId),
      });
      if (!dbUser) {
        return res.status(401).json({ message: "Unauthorized: User not found" });
      }
      if (dbUser.isBlocked) {
        return res.status(403).json({ message: "Forbidden: User is blocked" });
      }
      req.user = {
        userId: dbUser._id.toString(),
        email: dbUser.email,
        role: dbUser.role,
        name: dbUser.name,
        businessName: dbUser.businessName,
        subscriptionPlan: dbUser.subscriptionPlan || "free",
      };
    } else {
      req.user = decoded;
    }

    next();
  } catch (err) {
    return res
      .status(401)
      .json({ message: "Unauthorized: Invalid or expired token" });
  }
}

// Middleware: Role check
function verifyRole(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user || !allowedRoles.includes(req.user.role)) {
      return res
        .status(403)
        .json({ message: "Forbidden: Insufficient permissions" });
    }
    next();
  };
}

// Health check
app.get("/", (req, res) => {
  res.json({ message: "PizzaHub Server is running smoothly!" });
});

// Register (Sign Up)
app.post("/api/auth/register", async (req, res) => {
  try {
    if (!usersCollection) {
      return res.status(503).json({ message: "Database not connected yet" });
    }

    const { name, email, password, image, role, businessName } = req.body;
    if (!name || !email || !password) {
      return res
        .status(400)
        .json({ message: "Name, email, and password are required" });
    }

    const hasUpper = /[A-Z]/.test(password);
    const hasLower = /[a-z]/.test(password);
    if (password.length < 6 || !hasUpper || !hasLower) {
      return res.status(400).json({
        message:
          "Password must be at least 6 characters with 1 uppercase and 1 lowercase letter",
      });
    }

    // Public sign-up never allows admin
    const safeRole = role === "vendor" ? "vendor" : "customer";
    const normalizedEmail = email.trim().toLowerCase();

    const existingUser = await usersCollection.findOne({
      email: normalizedEmail,
    });
    if (existingUser) {
      return res
        .status(409)
        .json({ message: "An account with this email already exists" });
    }

    const newUser = {
      name: name.trim(),
      email: normalizedEmail,
      password,
      image: image?.trim() || "",
      role: safeRole,
      isBlocked: false,
      businessName:
        safeRole === "vendor"
          ? businessName?.trim() || `${name.trim()}'s Pizza Kitchen`
          : null,
      subscriptionPlan: safeRole === "vendor" ? "free" : null,
      subscriptionExpiresAt: null,
      createdAt: new Date(),
    };

    const result = await usersCollection.insertOne(newUser);
    const createdUser = { ...newUser, _id: result.insertedId };
    delete createdUser.password;

    const token = createToken(createdUser);
    return res.status(201).json({
      message: "Account created successfully!",
      user: createdUser,
      token,
    });
  } catch (err) {
    console.error("Register error:", err);
    return res.status(500).json({ message: "Failed to register user" });
  }
});

// Login (Sign In)
app.post("/api/auth/login", async (req, res) => {
  try {
    if (!usersCollection) {
      return res.status(503).json({ message: "Database not connected yet" });
    }

    const { email, password } = req.body;
    if (!email || !password) {
      return res
        .status(400)
        .json({ message: "Email and password are required" });
    }

    const normalizedEmail = email.trim().toLowerCase();
    const user = await usersCollection.findOne({ email: normalizedEmail });

    if (!user || user.password !== password) {
      return res.status(401).json({ message: "Invalid email or password" });
    }

    if (user.isBlocked) {
      return res
        .status(403)
        .json({ message: "Your account is blocked. Contact support." });
    }

    const safeUser = { ...user };
    delete safeUser.password;
    const token = createToken(safeUser);

    return res.status(200).json({
      message: "Signed in successfully!",
      user: safeUser,
      token,
    });
  } catch (err) {
    console.error("Login error:", err);
    return res.status(500).json({ message: "Failed to sign in" });
  }
});

// Current logged-in user
app.get("/api/auth/me", verifyToken, async (req, res) => {
  try {
    if (!usersCollection) {
      return res.status(503).json({ message: "Database not connected yet" });
    }

    const user = await usersCollection.findOne({
      _id: new ObjectId(req.user.userId),
    });
    if (!user) {
      return res.status(404).json({ message: "User not found" });
    }

    const safeUser = { ...user };
    delete safeUser.password;
    return res.json({ user: safeUser });
  } catch (err) {
    return res.status(500).json({ message: "Failed to load user profile" });
  }
});

// Public: Get approved & active menu items (with search, category, location, price sort)
app.get("/api/menu", async (req, res) => {
  try {
    if (!menuItemsCollection) {
      return res.json({ items: [] });
    }

    const { search = "", category = "", location = "", sort = "" } = req.query;
    const query = {
      status: "approved",
      isActive: { $ne: false },
    };

    if (search.trim()) {
      query.itemName = { $regex: search.trim(), $options: "i" };
    }
    if (category.trim() && category !== "All") {
      query.category = category.trim();
    }
    if (location.trim() && location !== "All") {
      query.location = { $regex: location.trim(), $options: "i" };
    }

    let sortOption = { createdAt: -1 };
    if (sort === "price_asc") sortOption = { price: 1 };
    if (sort === "price_desc") sortOption = { price: -1 };

    const items = await menuItemsCollection
      .find(query)
      .sort(sortOption)
      .toArray();
    return res.json({ items });
  } catch (err) {
    console.error("Get menu error:", err);
    return res.status(500).json({ message: "Failed to fetch menu items" });
  }
});

// Protected: Get single item details
app.get("/api/menu/:id", verifyToken, async (req, res) => {
  try {
    if (!menuItemsCollection) {
      return res.status(503).json({ message: "Database not connected yet" });
    }

    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ message: "Invalid menu item ID" });
    }

    const item = await menuItemsCollection.findOne({
      _id: new ObjectId(req.params.id),
    });

    if (!item) {
      return res.status(404).json({ message: "Menu item not found" });
    }

    return res.json({ item });
  } catch (err) {
    return res.status(500).json({ message: "Failed to fetch item details" });
  }
});

// Vendor: Create menu item (default status: pending)
app.post(
  "/api/vendor/menu",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      const { itemName, category, description, price, location, images } =
        req.body;

      if (!itemName || !category || !description || !price || !location) {
        return res
          .status(400)
          .json({ message: "All required fields must be filled" });
      }

      const numericPrice = Number(price);
      if (Number.isNaN(numericPrice) || numericPrice <= 0) {
        return res
          .status(400)
          .json({ message: "Price must be a positive number" });
      }

      const vendorDoc = await usersCollection.findOne({
        _id: new ObjectId(req.user.userId),
      });
      const plan = vendorDoc?.subscriptionPlan || "free";

      // Free plan limit: max 3 active/listed items
      if (plan !== "premium") {
        const activeCount = await menuItemsCollection.countDocuments({
          vendorId: req.user.userId,
          status: { $ne: "rejected" },
        });
        if (activeCount >= 3) {
          return res.status(403).json({
            message:
              "Free plan allows up to 3 menu items. Upgrade to Premium for unlimited items.",
          });
        }
      }

      const imageList = Array.isArray(images)
        ? images.filter(Boolean)
        : images
        ? [images]
        : [];

      if (imageList.length === 0) {
        return res
          .status(400)
          .json({ message: "At least one item image is required" });
      }

      const newItem = {
        vendorId: req.user.userId,
        vendorName:
          vendorDoc?.businessName || vendorDoc?.name || "Pizza Vendor",
        isPremiumVendor: plan === "premium",
        itemName: itemName.trim(),
        category: category.trim(),
        description: description.trim(),
        price: numericPrice,
        location: location.trim(),
        images: imageList,
        status: "pending",
        isActive: true,
        createdAt: new Date(),
      };

      const result = await menuItemsCollection.insertOne(newItem);
      return res.status(201).json({
        message: "Menu item submitted! Waiting for admin approval.",
        item: { ...newItem, _id: result.insertedId },
      });
    } catch (err) {
      console.error("Create menu error:", err);
      return res.status(500).json({ message: "Failed to add menu item" });
    }
  }
);

// Vendor: Get own menu items
app.get(
  "/api/vendor/menu",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      const items = await menuItemsCollection
        .find({ vendorId: req.user.userId })
        .sort({ createdAt: -1 })
        .toArray();
      return res.json({ items });
    } catch (err) {
      return res.status(500).json({ message: "Failed to load vendor menu" });
    }
  }
);

// Customer: Place an order
app.post(
  "/api/orders",
  verifyToken,
  verifyRole("customer"),
  async (req, res) => {
    try {
      const { itemId, deliveryDate, deliveryAddress, message } = req.body;

      if (!itemId || !ObjectId.isValid(itemId)) {
        return res.status(400).json({ message: "Valid menu item is required" });
      }
      if (!deliveryDate || !deliveryAddress?.trim()) {
        return res
          .status(400)
          .json({ message: "Delivery date and address are required" });
      }

      const item = await menuItemsCollection.findOne({
        _id: new ObjectId(itemId),
      });

      if (!item) {
        return res.status(404).json({ message: "Menu item not found" });
      }
      if (item.status !== "approved" || item.isActive === false) {
        return res
          .status(400)
          .json({ message: "This item is currently unavailable for ordering" });
      }
      if (item.vendorId === req.user.userId) {
        return res
          .status(403)
          .json({ message: "You cannot order your own menu item" });
      }

      // Prevent duplicate active order for same item & deliveryDate
      const duplicateOrder = await ordersCollection.findOne({
        customerId: req.user.userId,
        itemId: item._id.toString(),
        deliveryDate: deliveryDate.trim(),
        status: { $in: ["pending", "accepted"] },
      });

      if (duplicateOrder) {
        return res.status(409).json({
          message:
            "You already have an active order for this item on this delivery date",
        });
      }

      const newOrder = {
        itemId: item._id.toString(),
        itemName: item.itemName,
        itemImage: item.images?.[0] || "",
        price: item.price,
        vendorId: item.vendorId,
        vendorName: item.vendorName || "Pizza Vendor",
        customerId: req.user.userId,
        customerName: req.user.name,
        customerEmail: req.user.email,
        deliveryDate: deliveryDate.trim(),
        deliveryAddress: deliveryAddress.trim(),
        message: message?.trim() || "",
        status: "pending",
        createdAt: new Date(),
      };

      const result = await ordersCollection.insertOne(newOrder);
      return res.status(201).json({
        message: "Order placed successfully!",
        order: { ...newOrder, _id: result.insertedId },
      });
    } catch (err) {
      console.error("Create order error:", err);
      return res.status(500).json({ message: "Failed to place order" });
    }
  }
);

// Customer: Get own orders (with optional status filter)
app.get(
  "/api/orders/my",
  verifyToken,
  verifyRole("customer"),
  async (req, res) => {
    try {
      const { status = "" } = req.query;
      const query = { customerId: req.user.userId };

      if (status && status !== "all") {
        query.status = status.toLowerCase();
      }

      const orders = await ordersCollection
        .find(query)
        .sort({ createdAt: -1 })
        .toArray();

      return res.json({ orders });
    } catch (err) {
      console.error("Get customer orders error:", err);
      return res.status(500).json({ message: "Failed to fetch your orders" });
    }
  }
);

// Customer: Cancel own pending order
app.patch(
  "/api/orders/:id/cancel",
  verifyToken,
  verifyRole("customer"),
  async (req, res) => {
    try {
      if (!ObjectId.isValid(req.params.id)) {
        return res.status(400).json({ message: "Invalid order ID" });
      }

      const order = await ordersCollection.findOne({
        _id: new ObjectId(req.params.id),
      });

      if (!order) {
        return res.status(404).json({ message: "Order not found" });
      }

      if (order.customerId !== req.user.userId) {
        return res
          .status(403)
          .json({ message: "Forbidden: You can only cancel your own orders" });
      }

      if (order.status !== "pending") {
        return res.status(400).json({
          message: `Cannot cancel an order that is already ${order.status}`,
        });
      }

      await ordersCollection.updateOne(
        { _id: new ObjectId(req.params.id) },
        { $set: { status: "cancelled", updatedAt: new Date() } }
      );

      return res.json({ message: "Order cancelled successfully" });
    } catch (err) {
      console.error("Cancel order error:", err);
      return res.status(500).json({ message: "Failed to cancel order" });
    }
  }
);

// Vendor: Update own menu item (if edited, reset status to pending for review)
app.patch(
  "/api/vendor/menu/:id",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      if (!ObjectId.isValid(req.params.id)) {
        return res.status(400).json({ message: "Invalid menu item ID" });
      }

      const item = await menuItemsCollection.findOne({
        _id: new ObjectId(req.params.id),
      });

      if (!item) {
        return res.status(404).json({ message: "Menu item not found" });
      }

      if (item.vendorId !== req.user.userId) {
        return res
          .status(403)
          .json({ message: "Forbidden: You can only edit your own items" });
      }

      const updates = { updatedAt: new Date() };
      const { itemName, category, description, price, location, isActive } =
        req.body;

      let contentChanged = false;
      if (typeof itemName === "string" && itemName.trim()) {
        updates.itemName = itemName.trim();
        contentChanged = true;
      }
      if (typeof category === "string" && category.trim()) {
        updates.category = category.trim();
        contentChanged = true;
      }
      if (typeof description === "string" && description.trim()) {
        updates.description = description.trim();
        contentChanged = true;
      }
      if (price !== undefined) {
        const numericPrice = Number(price);
        if (Number.isNaN(numericPrice) || numericPrice <= 0) {
          return res
            .status(400)
            .json({ message: "Price must be a positive number" });
        }
        updates.price = numericPrice;
        contentChanged = true;
      }
      if (typeof location === "string" && location.trim()) {
        updates.location = location.trim();
        contentChanged = true;
      }
      if (typeof isActive === "boolean") {
        updates.isActive = isActive;
      }

      if (contentChanged) {
        updates.status = "pending";
      }

      await menuItemsCollection.updateOne(
        { _id: new ObjectId(req.params.id) },
        { $set: updates }
      );

      return res.json({
        message: contentChanged
          ? "Menu item updated and sent for admin re-approval."
          : "Menu item updated.",
      });
    } catch (err) {
      console.error("Update vendor menu error:", err);
      return res.status(500).json({ message: "Failed to update menu item" });
    }
  }
);

// Vendor: Delete own menu item
app.delete(
  "/api/vendor/menu/:id",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      if (!ObjectId.isValid(req.params.id)) {
        return res.status(400).json({ message: "Invalid menu item ID" });
      }

      const item = await menuItemsCollection.findOne({
        _id: new ObjectId(req.params.id),
      });

      if (!item) {
        return res.status(404).json({ message: "Menu item not found" });
      }

      if (item.vendorId !== req.user.userId) {
        return res
          .status(403)
          .json({ message: "Forbidden: You can only delete your own items" });
      }

      await menuItemsCollection.deleteOne({ _id: new ObjectId(req.params.id) });
      return res.json({ message: "Menu item deleted successfully" });
    } catch (err) {
      console.error("Delete vendor menu error:", err);
      return res.status(500).json({ message: "Failed to delete menu item" });
    }
  }
);

// Vendor: Get orders placed on own menu items
app.get(
  "/api/vendor/orders",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      const orders = await ordersCollection
        .find({ vendorId: req.user.userId })
        .sort({ createdAt: -1 })
        .toArray();
      return res.json({ orders });
    } catch (err) {
      console.error("Get vendor orders error:", err);
      return res.status(500).json({ message: "Failed to load customer orders" });
    }
  }
);

// Vendor: Accept or reject an order for own menu item
app.patch(
  "/api/vendor/orders/:id/status",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      if (!ObjectId.isValid(req.params.id)) {
        return res.status(400).json({ message: "Invalid order ID" });
      }

      const { status } = req.body;
      if (!["accepted", "rejected"].includes(status)) {
        return res
          .status(400)
          .json({ message: "Status must be either 'accepted' or 'rejected'" });
      }

      const order = await ordersCollection.findOne({
        _id: new ObjectId(req.params.id),
      });

      if (!order) {
        return res.status(404).json({ message: "Order not found" });
      }

      if (order.vendorId !== req.user.userId) {
        return res.status(403).json({
          message: "Forbidden: This order does not belong to your menu items",
        });
      }

      await ordersCollection.updateOne(
        { _id: new ObjectId(req.params.id) },
        { $set: { status, updatedAt: new Date() } }
      );

      return res.json({ message: `Order marked as ${status}.` });
    } catch (err) {
      console.error("Update vendor order status error:", err);
      return res.status(500).json({ message: "Failed to update order status" });
    }
  }
);

// Admin: Get all users (excluding passwords)
app.get(
  "/api/admin/users",
  verifyToken,
  verifyRole("admin"),
  async (req, res) => {
    try {
      const users = await usersCollection
        .find({}, { projection: { password: 0 } })
        .sort({ createdAt: -1 })
        .toArray();
      return res.json({ users });
    } catch (err) {
      console.error("Admin get users error:", err);
      return res.status(500).json({ message: "Failed to fetch users" });
    }
  }
);

// Admin: Block or unblock a user (cannot block own admin account)
app.patch(
  "/api/admin/users/:id/block",
  verifyToken,
  verifyRole("admin"),
  async (req, res) => {
    try {
      if (!ObjectId.isValid(req.params.id)) {
        return res.status(400).json({ message: "Invalid user ID" });
      }

      if (req.params.id === req.user.userId) {
        return res
          .status(400)
          .json({ message: "You cannot block your own admin account" });
      }

      const targetUser = await usersCollection.findOne({
        _id: new ObjectId(req.params.id),
      });

      if (!targetUser) {
        return res.status(404).json({ message: "User not found" });
      }

      const nextBlocked =
        typeof req.body.isBlocked === "boolean"
          ? req.body.isBlocked
          : !targetUser.isBlocked;

      await usersCollection.updateOne(
        { _id: new ObjectId(req.params.id) },
        { $set: { isBlocked: nextBlocked, updatedAt: new Date() } }
      );

      return res.json({
        message: nextBlocked
          ? "User account blocked."
          : "User account unblocked.",
      });
    } catch (err) {
      console.error("Admin block user error:", err);
      return res.status(500).json({ message: "Failed to update user status" });
    }
  }
);

// Admin: Get all menu items (pending, approved, rejected)
app.get(
  "/api/admin/menu",
  verifyToken,
  verifyRole("admin"),
  async (req, res) => {
    try {
      const { status = "" } = req.query;
      const query = {};
      if (status && status !== "all") {
        query.status = status.toLowerCase();
      }

      const items = await menuItemsCollection
        .find(query)
        .sort({ createdAt: -1 })
        .toArray();
      return res.json({ items });
    } catch (err) {
      console.error("Admin get menu error:", err);
      return res.status(500).json({ message: "Failed to load menu items" });
    }
  }
);

// Admin: Approve or reject a menu item
app.patch(
  "/api/admin/menu/:id/status",
  verifyToken,
  verifyRole("admin"),
  async (req, res) => {
    try {
      if (!ObjectId.isValid(req.params.id)) {
        return res.status(400).json({ message: "Invalid menu item ID" });
      }

      const { status } = req.body;
      if (!["approved", "rejected"].includes(status)) {
        return res
          .status(400)
          .json({ message: "Status must be 'approved' or 'rejected'" });
      }

      const item = await menuItemsCollection.findOne({
        _id: new ObjectId(req.params.id),
      });

      if (!item) {
        return res.status(404).json({ message: "Menu item not found" });
      }

      await menuItemsCollection.updateOne(
        { _id: new ObjectId(req.params.id) },
        { $set: { status, updatedAt: new Date() } }
      );

      return res.json({ message: `Menu item marked as ${status}.` });
    } catch (err) {
      console.error("Admin menu status error:", err);
      return res.status(500).json({ message: "Failed to update item status" });
    }
  }
);

// Authenticated user: Update profile name & image
app.patch("/api/auth/profile", verifyToken, async (req, res) => {
  try {
    const { name, image } = req.body;
    const updates = { updatedAt: new Date() };

    if (typeof name === "string" && name.trim()) {
      updates.name = name.trim();
    }
    if (typeof image === "string") {
      updates.image = image.trim();
    }

    await usersCollection.updateOne(
      { _id: new ObjectId(req.user.userId) },
      { $set: updates }
    );

    const updatedUser = await usersCollection.findOne(
      { _id: new ObjectId(req.user.userId) },
      { projection: { password: 0 } }
    );

    return res.json({
      message: "Profile updated successfully!",
      user: updatedUser,
    });
  } catch (err) {
    console.error("Update profile error:", err);
    return res.status(500).json({ message: "Failed to update profile" });
  }
});

// Vendor: Create Stripe Checkout Session for Premium Subscription
app.post(
  "/api/vendor/subscription/checkout",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      if (!stripe) {
        return res.status(503).json({
          message:
            "Stripe is not configured yet. Add STRIPE_SECRET_KEY in pizzahub-server/.env.",
        });
      }

      const clientOrigin =
        process.env.CLIENT_URL || "http://localhost:3000";

      const session = await stripe.checkout.sessions.create({
        mode: "payment",
        payment_method_types: ["card"],
        customer_email: req.user.email,
        line_items: [
          {
            price_data: {
              currency: "usd",
              product_data: {
                name: "PizzaHub Vendor Premium Plan (30 Days)",
                description:
                  "Unlimited menu items and featured placement on PizzaHub",
              },
              unit_amount: 1900, // $19.00
            },
            quantity: 1,
          },
        ],
        metadata: {
          vendorId: req.user.userId,
          vendorEmail: req.user.email,
          plan: "premium",
        },
        success_url: `${clientOrigin}/dashboard/vendor/subscription?session_id={CHECKOUT_SESSION_ID}&status=success`,
        cancel_url: `${clientOrigin}/dashboard/vendor/subscription?status=cancelled`,
      });

      return res.json({ url: session.url, sessionId: session.id });
    } catch (err) {
      console.error("Stripe checkout error:", err);
      return res
        .status(500)
        .json({ message: "Failed to start Stripe checkout session" });
    }
  }
);

// Vendor: Confirm Stripe Checkout Session & record transaction
app.post(
  "/api/vendor/subscription/confirm",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      const { sessionId } = req.body;
      if (!sessionId) {
        return res.status(400).json({ message: "Checkout sessionId is required" });
      }
      if (!stripe) {
        return res.status(503).json({ message: "Stripe is not configured" });
      }

      const session = await stripe.checkout.sessions.retrieve(sessionId);
      if (session.payment_status !== "paid") {
        return res
          .status(400)
          .json({ message: "Payment is not completed yet" });
      }

      const existingTx = transactionsCollection
        ? await transactionsCollection.findOne({ sessionId: session.id })
        : null;

      const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);

      await usersCollection.updateOne(
        { _id: new ObjectId(req.user.userId) },
        {
          $set: {
            subscriptionPlan: "premium",
            subscriptionExpiresAt: expiresAt,
            updatedAt: new Date(),
          },
        }
      );

      if (menuItemsCollection) {
        await menuItemsCollection.updateMany(
          { vendorId: req.user.userId },
          { $set: { isPremiumVendor: true } }
        );
      }

      if (transactionsCollection && !existingTx) {
        await transactionsCollection.insertOne({
          sessionId: session.id,
          vendorId: req.user.userId,
          vendorName: req.user.businessName || req.user.name,
          vendorEmail: req.user.email,
          plan: "premium",
          amount: (session.amount_total || 1900) / 100,
          currency: (session.currency || "usd").toUpperCase(),
          status: "paid",
          createdAt: new Date(),
        });
      }

      const updatedUser = await usersCollection.findOne(
        { _id: new ObjectId(req.user.userId) },
        { projection: { password: 0 } }
      );

      return res.json({
        message: "Premium subscription activated for 30 days!",
        user: updatedUser,
      });
    } catch (err) {
      console.error("Confirm subscription error:", err);
      return res
        .status(500)
        .json({ message: "Failed to confirm subscription payment" });
    }
  }
);

// Admin: Get all transactions
app.get(
  "/api/admin/transactions",
  verifyToken,
  verifyRole("admin"),
  async (req, res) => {
    try {
      if (!transactionsCollection) {
        return res.json({ transactions: [] });
      }
      const transactions = await transactionsCollection
        .find({})
        .sort({ createdAt: -1 })
        .toArray();
      return res.json({ transactions });
    } catch (err) {
      console.error("Admin get transactions error:", err);
      return res.status(500).json({ message: "Failed to load transactions" });
    }
  }
);

// Authenticated user: Role-based dashboard summary counts
app.get("/api/dashboard/stats", verifyToken, async (req, res) => {
  try {
    if (req.user.role === "customer") {
      const orders = await ordersCollection
        .find({ customerId: req.user.userId })
        .toArray();

      const stats = {
        totalOrders: orders.length,
        pendingOrders: orders.filter((o) => o.status === "pending").length,
        acceptedOrders: orders.filter((o) => o.status === "accepted").length,
        rejectedOrders: orders.filter((o) => o.status === "rejected").length,
      };
      return res.json({ stats });
    }

    if (req.user.role === "vendor") {
      const [menuItems, vendorOrders, vendorDoc] = await Promise.all([
        menuItemsCollection.find({ vendorId: req.user.userId }).toArray(),
        ordersCollection.find({ vendorId: req.user.userId }).toArray(),
        usersCollection.findOne({ _id: new ObjectId(req.user.userId) }),
      ]);

      const stats = {
        totalMenuItems: menuItems.length,
        activeMenuItems: menuItems.filter(
          (m) => m.status === "approved" && m.isActive !== false
        ).length,
        pendingOrders: vendorOrders.filter((o) => o.status === "pending")
          .length,
        acceptedOrders: vendorOrders.filter((o) => o.status === "accepted")
          .length,
        subscriptionPlan: vendorDoc?.subscriptionPlan || "free",
      };
      return res.json({ stats });
    }

    if (req.user.role === "admin") {
      const [users, menuItems, transactions] = await Promise.all([
        usersCollection.find({}).toArray(),
        menuItemsCollection.find({}).toArray(),
        transactionsCollection
          ? transactionsCollection.find({}).toArray()
          : Promise.resolve([]),
      ]);

      const stats = {
        totalUsers: users.length,
        totalVendors: users.filter((u) => u.role === "vendor").length,
        totalCustomers: users.filter((u) => u.role === "customer").length,
        totalMenuItems: menuItems.length,
        pendingMenuItems: menuItems.filter((m) => m.status === "pending")
          .length,
        totalTransactions: transactions.length,
      };
      return res.json({ stats });
    }

    return res.status(403).json({ message: "Unsupported role" });
  } catch (err) {
    console.error("Dashboard stats error:", err);
    return res.status(500).json({ message: "Failed to load dashboard stats" });
  }
});

app.listen(port, () => {
  console.log(`Server listening on port ${port}`);
});